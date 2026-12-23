package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"beam2pk/internal/watchdog"
)

type forwarding interface {
	Valid() bool
	Renew() error
	Close() error
	Counters() (uint64, uint64, bool)
}
type checks interface {
	Alive() bool
	Close()
}
type homeVPN struct {
	booting                           bool
	clientMAC                         string
	network                           *networkOptions
	subscription, profile, failedExit string
	tunClient                         netip.Addr
	capture                           func(context.Context) (forwarding, error)
	link                              forwarding
	jobs                              checks
	last                              int64
	reconnect                         bool
	restarted                         bool
	retryAt                           time.Time
	failures                          int
	stable                            int
	direct                            func(context.Context) bool
}

func (a *app) saveHomeEvent(message string) {
	a.record(message)
	f, e := os.CreateTemp(a.dir, ".home-state-*.tmp")
	if e != nil {
		return
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(obj{"at": time.Now().Unix(), "route": "DIRECT", "message": message})
	if f.Close() == nil && e == nil {
		os.Rename(f.Name(), filepath.Join(a.dir, "state.json"))
	}
}

func directOK(ctx context.Context) bool {
	return checkWAN(ctx, 2500*time.Millisecond, false, "https://ya.ru/", "https://www.gstatic.com/generate_204")
}

func trialDirectOK(ctx context.Context) bool {
	return checkWAN(ctx, 1800*time.Millisecond, true, "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204")
}

// Long sessions have an eight-second budget. Leave the short trial's
// four-second deadline intact and still require an authenticated 204.
func networkDirectOK(ctx context.Context) bool {
	return checkWAN(ctx, 2500*time.Millisecond, true, "https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204")
}

// No environment proxy or redirects. A WAN response only verifies the WAN.
func checkWAN(ctx context.Context, timeout time.Duration, strict204 bool, targets ...string) bool {
	tr := http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}
	defer tr.CloseIdleConnections()
	return tryWANEndpoints(ctx, &tr, timeout, strict204, targets...)
}

func tryWANEndpoints(ctx context.Context, tr http.RoundTripper, timeout time.Duration, strict204 bool, targets ...string) bool {
	for _, url := range targets {
		if ctx.Err() != nil {
			return false
		}
		check, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(check, "GET", url, nil)
		if err != nil || req.URL.Scheme != "https" {
			cancel()
			return false
		}
		res, e := tr.RoundTrip(req)
		ok := false
		if e == nil {
			ok = res.TLS != nil && check.Err() == nil && (res.StatusCode == 204 ||
				!strict204 && res.StatusCode >= 200 && res.StatusCode < 400)
			res.Body.Close()
		}
		cancel()
		if ok {
			return true
		}
	}
	return false
}

// The internet path and the VPN must independently pass. A fallback DIRECT
// answer can never validate the selected exit. No provider refresh in cron.
func healthyPaths(ctx context.Context, core probe.Session, direct func(context.Context) bool) (probe.Result, bool) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	dc := make(chan bool, 1)
	go func() { dc <- direct(ctx) }()
	result := core.Check(ctx)
	if !result.Accessible() || result.ViaRelay || !core.Alive() {
		return result, false
	}
	select {
	case ok := <-dc:
		return result, ok && ctx.Err() == nil
	case <-ctx.Done():
		return result, false
	}
}
func (a *app) startHome(ctx context.Context, s *subs.Subscription, c command, resume *homeVPN) (bool, string, error) {
	if !a.eligibleHome(s) || a.vpn != nil || !canProbe(s) || s.Selected == "" || s.Selected != c.ID || c.Text != "br0-home" {
		return false, "", errAction
	}
	act := "start"
	if a.active() {
		act = "recheck"
		// Never silently switch profiles while promoting a loopback proxy.
		a.conn.automatic = false
	}
	changed, _, err := a.sessionAction(ctx, s, command{Action: act, ID: s.Selected})
	if err != nil {
		return false, "", err
	}
	if !a.active() {
		return changed, "", nil
	}
	abort := func(e error) (bool, string, error) { a.stop(e.Error()); a.live = nil; return false, "", e }
	core, ok := a.conn.core.(probe.GatewaySession)
	if !ok || a.conn.viaRelay || !canProbe(s) || s.Expires > 0 && s.Expires <= time.Now().Unix()+60 {
		return abort(errors.New("Профиль или срок действия не подходит для домашнего VPN."))
	}
	v := resume
	if v == nil {
		v = &homeVPN{direct: directOK, reconnect: c.Reconnect, capture: func(ctx context.Context) (forwarding, error) { return a.trial.ForSession(a.conn.core).Forward(ctx) }}
	}
	if !v.direct(ctx) {
		return abort(errors.New("Не подтверждён прямой доступ в интернет. Сеть не переключалась."))
	}
	if path, e := core.Path(ctx); e != nil || path != "PROXY" {
		return abort(errors.New("Ядро не подтвердило готовность перехвата и выхода PROXY. Сеть не переключалась."))
	}
	return a.activateGateway(ctx, s, core, v, resume == nil, changed)
}

func (a *app) startChecks(v *homeVPN) (checks, error) {
	return watchdog.Start(func(parent context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if parent.Err() == nil && !a.closing && a.vpn == v {
			a.checkHome(parent, v, false)
		}
	}, true)
}

// Both modes must own a live cron schedule before opening the packet gates.
func (a *app) activateGateway(ctx context.Context, s *subs.Subscription, core probe.GatewaySession, v *homeVPN, fresh, changed bool) (bool, string, error) {
	abort := func(e error) (bool, string, error) { a.stop(e.Error()); a.live = nil; return false, "", e }
	if fresh {
		job, e := a.startChecks(v)
		if e != nil {
			return abort(e)
		}
		v.jobs = job
	}
	if !v.jobs.Alive() {
		v.jobs.Close()
		return abort(watchdog.ErrUnavailable)
	}
	link, e := v.capture(ctx)
	if e != nil {
		if fresh {
			v.jobs.Close()
		}
		return abort(e)
	}
	v.link = link
	v.last = time.Now().Unix()
	a.vpn = v
	if !core.Alive() || ctx.Err() != nil || !v.jobs.Alive() || !canProbe(s) {
		return abort(errors.New("Включение отменено. Проверьте соединение и защиту."))
	}
	if v.network != nil {
		if fresh && a.storeOptions(*v.network) != nil {
			return abort(errDisk)
		}
		if v.network.AutoStart {
			if err := a.armBoot(s, v); err != nil {
				return abort(err)
			}
			if ctx.Err() != nil || !v.link.Valid() || !v.jobs.Alive() || !core.Alive() {
				return abort(errBoot)
			}
		}
	}
	v.booting = false
	v.retryAt = time.Time{}
	a.conn.checked = v.last
	// Only wait for an exit event. No polling, intervals or telemetry in Beam2PK.
	go func() {
		<-core.Done()
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.vpn == v && a.conn.core == core && !a.closing {
			a.coreFailure(v)
		}
	}()
	return changed, "", nil
}

func (a *app) checkHome(ctx context.Context, v *homeVPN, manual bool) {
	if a.vpn != v {
		return
	}
	s := a.lib.Current()
	if v.link == nil {
		a.retryHome(ctx, v)
		return
	}
	if !v.jobs.Alive() || !canProbe(s) {
		a.stop("Истекло время защиты или срок подписки. VPN выключен.")
		return
	}
	if !v.link.Valid() {
		a.suspend(v, keenetic.ErrExpired.Error())
		return
	}
	core, ok := a.conn.core.(probe.GatewaySession)
	if !ok || !core.Alive() {
		a.coreFailure(v)
		return
	}
	path, e := core.Path(ctx)
	if e != nil {
		a.coreFailure(v)
		return
	}
	if path != "PROXY" {
		a.suspend(v, "Узел перестал отвечать. Восстановлен прямой маршрут.")
		return
	}
	measurement, ok := healthyPaths(ctx, core, v.direct)
	if !ok {
		reason := "Не подтверждён ответ HTTPS через VPN. Восстановлен прямой маршрут."
		if measurement.Accessible() && !measurement.ViaRelay && core.Alive() {
			reason = "Не подтверждён прямой доступ в интернет. VPN отключён."
		}
		a.suspend(v, reason)
		return
	}
	if ctx.Err() != nil || !core.Alive() {
		a.suspend(v, "Проверка прервана. Восстановлен прямой маршрут.")
		return
	}
	if err := v.link.Renew(); err != nil {
		if errors.Is(err, keenetic.ErrCheck) {
			a.suspend(v, "Нет подтверждения обратного трафика TUN. Восстановлен прямой маршрут.")
			return
		}
		// A failed lease refresh always tears down the old session. Only
		// verified cleanup permits a fresh preflight. A conflict during
		// that new preflight is terminal (see retryHome).
		if v.network != nil {
			reason := "Не удалось продлить защиту. Восстановлен прямой маршрут."
			switch {
			case errors.Is(err, keenetic.ErrCleanup):
				a.stop(keenetic.ErrCleanup.Error())
				return
			case errors.Is(err, keenetic.ErrHooks):
				reason = keenetic.ErrHooks.Error() + " Восстановлен прямой маршрут."
			case errors.Is(err, keenetic.ErrExpired):
				reason = keenetic.ErrExpired.Error()
			case errors.Is(err, keenetic.ErrLeaseWrite):
				reason = keenetic.ErrLeaseWrite.Error() + " Восстановлен прямой маршрут."
			case errors.Is(err, keenetic.ErrConflict):
				reason = "Не подтверждены интерфейс, службы или маршрут VPN. Восстановлен прямой маршрут."
			}
			a.suspend(v, reason)
			return
		}
		a.stop("Не удалось продлить защиту. VPN отключён.")
		return
	}
	v.last = time.Now().Unix()
	a.conn.checked = v.last
	if manual {
		a.confirm(s.Selected, measurement)
	}
	v.stable++
	if v.stable >= 4 {
		v.failures = 0
		v.restarted = false
	}
}

func (a *app) coreFailure(v *homeVPN) {
	if v.network == nil && (v.restarted || !v.link.Valid()) {
		a.stop("Ядро не восстановилось. Трафик идёт напрямую.")
		return
	}
	v.restarted = true
	a.suspend(v, "Ядро не отвечает. Восстановлен прямой маршрут.")
}

func (a *app) suspend(v *homeVPN, reason string) {
	if a.vpn != v || v.link == nil {
		return
	}
	// Only an explicitly configured network may start a fresh session
	// after lease expiry. The old link is never renewed or reused.
	if !v.reconnect || !v.jobs.Alive() || !canProbe(a.lib.Current()) ||
		v.network == nil && (v.tunClient.IsValid() || !v.link.Valid() || v.failures >= 5) {
		a.stop(reason)
		return
	}
	e := v.link.Close()
	v.link = nil
	if v.network != nil && v.network.AutoStart && a.disarmBoot() != nil {
		a.stop(errDisk.Error())
		return
	}
	if e != nil {
		a.record(reason)
		a.stop(keenetic.ErrCleanup.Error())
		return
	}
	v.failedExit = a.conn.best
	if a.conn.core != nil {
		a.conn.core.Stop()
	}
	a.conn = connection{message: reason}
	a.live = nil
	v.stable = 0
	delay := 10 * time.Second
	if v.network != nil && v.failures > 0 {
		delay = retryDelay(v.failures)
	}
	v.retryAt = time.Now().Add(delay)
	a.saveHomeEvent(reason)
}

func retryDelay(failures int) time.Duration {
	return time.Duration(15<<min(failures, 4)) * time.Second
}

// While waiting, no rules or core are left running. Retry only from the
// existing cron callback and never promote an unverified profile.
func (a *app) retryHome(parent context.Context, v *homeVPN) {
	if a.vpn != v || v.link != nil || parent.Err() != nil {
		return
	}
	s := a.lib.Current()
	if a.closing || v.tunClient.IsValid() && v.network == nil || !v.jobs.Alive() || !canProbe(s) || !v.reconnect && !v.booting ||
		v.network != nil && (!v.network.Reconnect && !v.booting || v.subscription != s.ID || v.profile != s.Selected) {
		a.stop("Автоподключение остановлено. Трафик идёт напрямую.")
		return
	}
	if time.Now().Before(v.retryAt) {
		return
	}
	timeout := 25 * time.Second
	if v.network != nil {
		timeout = 55 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	a.trialMu.Lock()
	a.cancelRetry = cancel
	a.trialMu.Unlock()
	defer func() {
		cancel()
		a.trialMu.Lock()
		a.cancelRetry = nil
		a.trialMu.Unlock()
	}()
	if v.booting && v.capture == nil {
		if err := a.bindNetwork(ctx, v); err != nil {
			if errors.Is(err, keenetic.ErrPeer) {
				v.retryAt = time.Now().Add(30 * time.Second)
				a.conn.message = "Ожидание выбранных устройств. Интернет работает напрямую."
				return
			}
			a.stop("Не удалось подтвердить домашнюю сеть. Автозапуск отменён.")
			return
		}
	}
	if !v.direct(ctx) {
		v.retryAt = time.Now().Add(30 * time.Second)
		a.conn.message = "Нет связи с провайдером. VPN выключен до восстановления интернета."
		return
	}
	v.failures++
	previousAccess, previousNotice := s.Access, s.Notice
	a.vpn = nil
	var changed bool
	var e error
	if v.network != nil {
		changed, _, e = a.connectNetwork(ctx, s, v, false)
	} else {
		changed, _, e = a.startHome(ctx, s, command{Action: "homeStart", ID: s.Selected, Text: "br0-home"}, v)
	}
	// Repeated identical transport failures must not rewrite flash on
	// every attempt. Always persist revocation or expiry.
	if changed && (!canProbe(s) || s.Access == "unknown" && (previousAccess != s.Access || previousNotice != s.Notice)) {
		a.lib.Revision = subs.ID()
		if a.lib.Save(a.dir) != nil {
			e = errDisk
		}
	}
	if e == nil && a.vpn == v && v.link != nil {
		return
	}
	if a.vpn == nil {
		if v.link != nil || !v.jobs.Alive() {
			v.jobs.Close()
			return
		}
		a.vpn = v
	}
	if !v.reconnect || v.network == nil && v.failures >= 5 || !v.jobs.Alive() || !canProbe(s) ||
		errors.Is(e, errDisk) || errors.Is(e, errAction) || errors.Is(e, probe.ErrProfile) || errors.Is(e, subs.ErrExpired) ||
		errors.Is(e, keenetic.ErrConflict) || errors.Is(e, keenetic.ErrCleanup) || errors.Is(e, probe.ErrGatewayPort) {
		a.stop("Переподключение остановлено. Проверьте профиль и состояние сети.")
		return
	}
	if a.conn.core != nil {
		a.stop("Не удалось безопасно восстановить VPN.")
		return
	}
	v.retryAt = time.Now().Add(retryDelay(v.failures))
	a.conn.message = "Подключение пока не восстановлено. Сеть работает напрямую."
}
