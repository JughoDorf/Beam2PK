package web

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

func (a *app) policy(s *subs.Subscription) {
	if a.trial == nil {
		return
	}
	s.SplitRU = !a.trial.Profiles()
	if a.trial.Profiles() {
		s.NativeXray = s.Kind == "url" && s.Format == "Xray JSON"
		s.ProviderRules = s.NativeXray
	}
}
func (a *app) eligibleHome(s *subs.Subscription) bool {
	if a.trial == nil || a.trial.LocalOnly() || s == nil || s.RelayID != "" {
		return false
	}
	if !a.trial.Profiles() {
		return s.SplitRU && !s.NativeXray
	}
	native := s.Kind == "url" && s.Format == "Xray JSON"
	return !s.SplitRU && s.NativeXray == native && s.ProviderRules == native
}
func (a *app) nativeRunner(s *subs.Subscription) (probe.Runner, error) {
	if a.trial == nil {
		return probe.XrayFor(a.dir, s.ID, s.ProviderRules)
	}
	r := probe.ProfileRunner(a.trial.LocalOnly())
	if !a.trial.Profiles() || !r.Installed() {
		return r, probe.ErrXray
	}
	if err := a.trial.BeforeStart(); err != nil {
		return r, err
	}
	return r, nil
}

// Use a dedicated store and a separately named Mihomo process.
func (a *app) EnableTrial(t *keenetic.Trial) error {
	a.trial = t
	a.openNetwork = a.launchNetwork
	for i := range a.lib.Items {
		s := &a.lib.Items[i]
		if (t.Profiles() || s.NativeXray && s.ProviderRules && !s.SplitRU && !t.LocalOnly()) && s.RelayID == "" {
			if t.Profiles() {
				a.policy(s)
			} else {
				s.NativeXray = false
				s.ProviderRules = false
				s.SplitRU = true
			}
			continue
		}
		if s.NativeXray || !s.SplitRU || s.RelayID != "" {
			return keenetic.ErrConflict
		}
	}
	core := probe.GatewayRunner()
	core.LocalOnly = t.LocalOnly()
	core.SplitRU = !t.Profiles()
	if !t.Profiles() {
		if err := core.CheckRules(); err != nil {
			return err
		}
	}
	a.run = func(ctx context.Context, nodes []subs.Node) ([]probe.Result, error) {
		if e := t.BeforeStart(); e != nil {
			return nil, e
		}
		return core.Measure(ctx, nodes)
	}
	a.start = func(ctx context.Context, n subs.Node, port int, expires int64) (probe.Session, probe.Result, error) {
		if e := t.BeforeStart(); e != nil {
			return nil, probe.Result{}, e
		}
		return core.Start(ctx, n, port, expires)
	}
	return nil
}

func trialScope(t *keenetic.Trial, r *http.Request, consent string) (*keenetic.Trial, error) {
	switch consent {
	case "br0-35s":
		return t, nil
	case "client-35s", tunConsent:
		// The home gate already authenticated this TLS peer. Never accept
		// an address from forwarded headers, the form or loopback.
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err == nil && r.TLS != nil {
			return t.ForClient(peer.Addr())
		}
	}
	return nil, errAction
}

func (a *app) homeTrial(w http.ResponseWriter, r *http.Request, c command) {
	s := a.lib.Current()
	trial, err := trialScope(a.trial, r, c.Text)
	if c.Text == tunConsent {
		if err != nil || !a.canTestTUN(s, c.ID) {
			send(w, 409, obj{"error": "Для TUN откройте панель по HTTPS с нужного устройства, остановите VPN и выберите профиль Xray."})
			return
		}
		a.tunTrial(w, r, trial, s)
		return
	}
	if err != nil || !a.eligibleHome(s) || !a.active() || c.ID != s.Selected || !canProbe(s) || a.conn.viaRelay {
		send(w, 409, obj{"error": "Сначала проверьте профиль на роутере."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 70*time.Second)
	a.trialMu.Lock()
	a.cancelTrial = cancel
	a.trialMu.Unlock()
	defer func() { cancel(); a.trialMu.Lock(); a.cancelTrial = nil; a.trialMu.Unlock() }()
	fail := func(msg string) { a.stop(msg); a.live = nil; send(w, 400, obj{"error": msg, "state": a.state()}) }
	if s.Expires > 0 && s.Expires < time.Now().Unix()+90 {
		fail("Срок подписки заканчивается. Тест отменён.")
		return
	}
	// Revalidate provider access before any packet from LAN can enter the tunnel.
	var profile subs.Profile
	for _, p := range s.Profiles {
		if p.ID == s.Selected {
			profile = p
			break
		}
	}
	if nodes, e := a.verifiedNodes(ctx, s, profile); e != nil || nodes == nil || s.Expires != a.conn.expires || !canProbe(s) {
		a.lib.Revision = subs.ID()
		if e := a.lib.Save(a.dir); e != nil {
			fail(errDisk.Error())
			return
		}
		fail("Проверьте подписку и срок действия. Тест отменён.")
		return
	}
	check := func(ctx context.Context) bool {
		if !a.conn.core.Alive() {
			return false
		}
		// The kernel lease gives a running trial four seconds. Check both
		// paths concurrently so a slow exit cannot starve the WAN check.
		_, ok := healthyPaths(ctx, a.conn.core, trialDirectOK)
		return ok
	}
	if !check(ctx) {
		fail("Не подтверждён доступ через VPN или напрямую. Перехват не включался.")
		return
	}
	summary := "Нет данных счётчиков. Прохождение трафика не подтверждено."
	report := func(tcp, udp uint64, ok bool) {
		if ok {
			summary = fmt.Sprintf("Пакеты в TProxy · TCP %d · UDP %d.", tcp, udp)
			if tcp+udp == 0 {
				summary += " Устройства не передали пакеты в тестовую цепочку."
			}
		}
	}
	if e := trial.ForSession(a.conn.core).Run(ctx, check, report); e != nil {
		fail(e.Error())
		return
	}
	a.stop("Тест завершён. Временный перехват снят, ядро остановлено. " + summary)
	a.live = nil
	send(w, 200, a.state())
}
