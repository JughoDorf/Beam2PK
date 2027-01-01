package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

const tunConsent = "client-tun-35s"

func (a *app) canTestTUN(s *subs.Subscription, id string) bool {
	return a.vpn == nil && a.conn.core == nil && a.eligibleHome(s) && a.trial.Profiles() && canProbe(s) && id != "" && s.Selected == id
}

type tunReport struct {
	tcp, udp, tx, rx uint64
	counted          bool
	checks           int
	worst            int
}

func (v tunReport) message() string {
	if !v.counted || v.tcp+v.udp == 0 || v.tx == 0 {
		return "Тест завершён. Трафик устройства через TUN не подтверждён."
	}
	if v.rx == 0 {
		return "Тест завершён. В TUN были запросы без ответных пакетов."
	}
	return fmt.Sprintf("TUN отключён. Пакеты устройства · TCP %d · UDP %d. Из TUN вернулось %d пак. Проверок HTTPS с роутера через VPN %d, до %d мс.", v.tcp, v.udp, v.rx, v.checks, v.worst)
}

// Flush headers only when both kernel gates are open. The browser receives
// one final JSON document on the same request, without a polling channel.
type trialReply struct {
	w                   http.ResponseWriter
	progress, committed bool
}

func (p *trialReply) started() error {
	if !p.progress {
		return nil
	}
	p.w.Header().Set("Content-Type", "application/json")
	p.w.Header().Set("X-Beam2PK-Trial", "tun")
	p.committed = true
	if _, err := p.w.Write([]byte("\n")); err != nil {
		return err
	}
	return http.NewResponseController(p.w).Flush()
}

func (p *trialReply) finish(code int, body obj) {
	if p.committed {
		json.NewEncoder(p.w).Encode(body)
		return
	}
	send(p.w, code, body)
}

func (a *app) tunTrial(w http.ResponseWriter, r *http.Request, trial *keenetic.Trial, s *subs.Subscription) {
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	a.trialMu.Lock()
	a.cancelTrial = cancel
	a.trialMu.Unlock()
	defer func() { cancel(); a.trialMu.Lock(); a.cancelTrial = nil; a.trialMu.Unlock() }()
	a.live = nil
	reply := trialReply{w: w, progress: r.Header.Get("X-Beam2PK-Progress") == "1"}
	summary, err := a.runTUN(ctx, trial, s, reply.started)
	if err != nil {
		msg := err.Error()
		if ctx.Err() != nil && !errors.Is(err, keenetic.ErrCleanup) {
			msg = "Тест TUN прерван. Перехват отключён."
		}
		if errors.Is(err, keenetic.ErrCleanup) {
			a.stop(keenetic.ErrCleanup.Error())
		} else {
			a.conn = connection{message: msg}
		}
		reply.finish(400, obj{"error": msg, "state": a.state()})
		return
	}
	a.conn = connection{message: summary.message()}
	reply.finish(200, a.state())
}

// The caller holds the panel action lock. The trial never creates a persistent
// VPN, changes the selected profile or schedules an automatic reconnection.
func (a *app) runTUN(ctx context.Context, peer *keenetic.Trial, s *subs.Subscription, started func() error) (v tunReport, err error) {
	if s == nil || !a.canTestTUN(s, s.Selected) {
		return v, errAction
	}
	trial, err := peer.ForTUN()
	if err != nil {
		return v, err
	}
	if opt := a.networkSettings(); opt.Overlay != nil {
		trial, err = trial.ForOverlayTest(opt.Overlay, opt.Scope, opt.Clients)
		if err != nil {
			return v, err
		}
	}
	core, _, _, e := a.prepareTUN(ctx, s, true)
	if e != nil {
		return v, e
	}
	defer core.Stop()
	check := func(child context.Context) bool {
		gateway, ok := core.(probe.GatewaySession)
		if !ok || !core.Alive() {
			return false
		}
		res, ok := healthyPaths(child, gateway, trialDirectOK)
		ok = ok && verifyGatewayPath(child, gateway) == nil && child.Err() == nil
		if ok {
			v.checks++
			v.worst = max(v.worst, res.MS)
		}
		return ok
	}
	if !check(ctx) {
		return v, errors.New("Не подтверждён прямой выход или VPN. Устройство не переключалось.")
	}
	if end, ok := ctx.Deadline(); ok && time.Until(end) < 40*time.Second {
		return v, errors.New("Подготовка заняла слишком долго. Устройство не переключалось.")
	}
	err = trial.RunTUN(ctx, check, func(tcp, udp uint64, ok bool) {
		v.tcp, v.udp = tcp, udp
		var seen bool
		v.tx, v.rx, seen = trial.TUNPackets()
		v.counted = ok && seen
	}, started)
	return v, err
}

func (a *app) prepareTUN(ctx context.Context, s *subs.Subscription, short bool) (probe.Session, probe.Result, string, error) {
	// A client trial inherits routing only, never household scope or retries.
	return a.prepareNetwork(ctx, s, networkOptions{Mode: "tun", Scope: "client", Routing: a.networkSettings().effective()}, "", short)
}

type networkLauncher func(context.Context, *subs.Subscription, networkOptions, string, bool, subs.Profile, []subs.Node) (probe.Session, probe.Result, string, error)

func (a *app) prepareNetwork(ctx context.Context, s *subs.Subscription, o networkOptions, exclude string, short bool) (probe.Session, probe.Result, string, error) {
	return a.prepareNetworkRetry(ctx, s, o, exclude, short, nil)
}

func (a *app) prepareNetworkRetry(ctx context.Context, s *subs.Subscription, o networkOptions, exclude string, short bool, retry *homeVPN) (probe.Session, probe.Result, string, error) {
	var targets []subs.Profile
	for _, p := range s.Profiles {
		if p.ID == s.Selected {
			targets = []subs.Profile{p}
			break
		}
	}
	if len(targets) != 1 {
		return nil, probe.Result{}, "", probe.ErrProfile
	}
	nodes, e := a.verifyProvider(ctx, s, true, targets...)
	if e != nil {
		if retry != nil && s.Kind == "url" && temporaryCatalog(e) {
			e = &catalogUnavailable{e}
		}
		return nil, probe.Result{}, "", e
	}
	if nodes == nil || !canProbe(s) {
		return nil, probe.Result{}, "", errors.New("Не удалось подтвердить подписку. Проверьте доступ и обновите список профилей.")
	}
	if s.Expires > 0 && s.Expires <= time.Now().Unix()+95 {
		return nil, probe.Result{}, "", subs.ErrExpired
	}
	if retry != nil {
		if e := a.consumeWait(retry); e != nil {
			return nil, probe.Result{}, "", e
		}
		retry.catalogFailures = 0
		if ctx.Err() != nil {
			return nil, probe.Result{}, "", ctx.Err()
		}
	}
	if a.openNetwork == nil {
		return nil, probe.Result{}, "", probe.ErrCore
	}
	session, result, name, err := a.openNetwork(ctx, s, o, exclude, short, targets[0], nodes)
	if err == nil {
		switch {
		case ctx.Err() != nil:
			err = ctx.Err()
		case session == nil || !session.Alive():
			err = errGatewayUnavailable
		case name == "" || name != targets[0].Pinned:
			err = errMember
		case !result.Accessible() || result.ViaRelay:
			err = probe.ErrAccess
		}
	}
	if err != nil {
		if session != nil {
			session.Stop()
		}
		if errors.Is(err, probe.ErrAccess) {
			if dns, _ := ctx.Value(endpointKey{}).(*subs.EndpointDNS); dns != nil && ctx.Err() == nil {
				dns.Failed()
			}
			err = accessProblem(result)
		}
		return nil, probe.Result{}, "", err
	}
	return session, result, name, nil
}

func (a *app) launchNetwork(ctx context.Context, s *subs.Subscription, o networkOptions, exclude string, short bool, target subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
	dns, _ := ctx.Value(endpointKey{}).(*subs.EndpointDNS)
	// A hard process deadline applies only to explicit short trials.
	expires := s.Expires
	if short {
		expires = time.Now().Unix() + 95
	}
	if !s.NativeXray {
		if !a.eligibleHome(s) || !a.trial.Profiles() || !o.compatible(s) {
			return nil, probe.Result{}, "", errAction
		}
		runner := probe.GatewayRunner().WithEndpointDNS(dns)
		runner.Routing = o.Routing
		// Recovery uses the same pinned exit and the same startup budget.
		return a.mihomoExit(ctx, s, target, nodes, exclude, func(ctx context.Context, n subs.Node) (probe.Session, probe.Result, error) {
			if err := a.trial.BeforeStart(); err != nil {
				return nil, probe.Result{}, err
			}
			return runner.StartMihomoNetwork(ctx, o.Mode, n, a.port, expires)
		})
	}
	runner, e := a.nativeRunnerFor(s, o.Routing)
	if e != nil {
		return nil, probe.Result{}, "", e
	}
	runner = runner.WithEndpointDNS(dns)
	runner.Routing = o.Routing
	if exclude != "" {
		return nil, probe.Result{}, "", errMember
	}
	if o.Mode == "tproxy" {
		return runner.StartTProxy(ctx, target, nodes, a.port, expires)
	}
	if o.Mode != "tun" {
		return nil, probe.Result{}, "", errAction
	}
	return runner.StartTUN(ctx, target, nodes, a.port, expires)
}

func (a *app) tunPeer(r *http.Request, consent string) (*keenetic.Trial, error) {
	addr, e := netip.ParseAddrPort(r.RemoteAddr)
	if e != nil || a.trial == nil {
		return nil, errAction
	}
	if consent == "client-tun" && r.TLS != nil {
		peer, e := a.trial.ForClient(addr.Addr())
		if e != nil {
			return nil, e
		}
		return peer.ForTUN()
	}
	if consent == "admin-tun-once" && r.TLS == nil && addr.Addr().IsLoopback() && len(r.Header.Values("Origin")) == 0 {
		return a.trial.AdminTUN(a.dir)
	}
	return nil, errAction
}

func (a *app) startClientTUN(r *http.Request, s *subs.Subscription, c command) (bool, string, error) {
	if c.Reconnect || !a.canTestTUN(s, c.ID) {
		return false, "", errAction
	}
	one, e := a.tunPeer(r, c.Text)
	if e != nil {
		return false, "", e
	}
	ip := one.TUNClient()
	if !ip.IsValid() {
		return false, "", keenetic.ErrPeer
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	a.live = nil
	if probe.LaunchLimits().Low {
		return false, "", probe.ErrMemory
	}
	session, check, name, e := a.prepareTUN(ctx, s, false)
	if e != nil {
		return false, "", e
	}
	core, ok := session.(probe.GatewaySession)
	if !ok {
		session.Stop()
		return false, "", probe.ErrTUN
	}
	v := &homeVPN{tunClient: ip, capture: func(ctx context.Context) (forwarding, error) {
		return one.ForwardTUN(ctx)
	}}
	v.initWAN()
	if err := verifyLaunch(ctx, s, v, core, check); err != nil {
		core.Stop()
		return false, "", err
	}
	a.conn = connection{core: core, best: name, since: time.Now().Unix(), expires: s.Expires}
	a.confirm(s.Selected, check)
	return a.activateGateway(ctx, s, core, v, true, true)
}
