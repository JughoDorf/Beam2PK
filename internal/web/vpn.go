package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
	"beam2pk/internal/watchdog"
)

type forwarding interface {
	Valid() bool
	Renew() error
	Close() error
	LastCounters() (uint64, uint64, bool)
}
type checks interface {
	Alive() bool
	Done() <-chan struct{}
	Close()
}

const maxAttempts = 5
const maxPrerequisites = 10

type homeVPN struct {
	ndmInbox                          chan ndmRequest
	ndmMissed                         atomic.Uint32
	unverifiedFilter                  bool
	endpointDNS                       subs.EndpointDNS
	udp                               udpWindow
	memberAtLaunch                    int
	waits                             int
	wanWait                           wanWait
	catalogFailures                   int
	catalogStandby                    bool
	waitSaved                         bool // durable permission to wait, consumed before a launch
	scheduleLost                      bool // no more callbacks until restart, cancellation still allowed
	checkOutage                       bool // active marker from a panel-only restart
	runID                             string
	booting                           bool
	clientMAC                         string
	network                           *networkOptions
	starting                          *subs.Subscription // staged metadata during manual admission only
	subscription, profile, failedExit string
	tunClient                         netip.Addr
	capture                           func(context.Context) (forwarding, error)
	link                              forwarding
	jobs                              checks
	watchingJobs                      bool
	stopped                           bool // terminal, even if cleanup already detached the link
	last                              int64
	reconnect                         bool
	restarted                         bool
	retryAt                           time.Time
	interruptedAt                     time.Time
	directTime                        time.Duration
	recoveries                        int
	failures                          int
	stable                            int
	direct                            func(context.Context) bool
	wan                               *wanVerifier
}

func (a *app) saveHomeEvent(message string) {
	a.record(message)
	if message == keenetic.ErrCleanup.Error() {
		if err := a.storeCaptureStatus("UNKNOWN", message); err != nil {
			a.record("Не удалось сохранить предупреждение об очистке правил. Проверьте накопитель.")
		}
		return
	}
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

// Rare changes of the cleanup status must survive a restart. No periodic
// writes and no saved message from disk is ever echoed to the browser.
func (a *app) storeCaptureStatus(route, message string) error {
	b, err := json.Marshal(obj{"at": time.Now().Unix(), "route": route, "message": message})
	if err != nil {
		return errDisk
	}
	return a.writeNetworkState(filepath.Join(a.dir, "state.json"), b)
}

// CheckStoredCapture reads only the cleanup marker. The installer
// separately verifies live processes, interfaces and recovery intent.
func CheckStoredCapture(dir string) error {
	data, err := readPrivateFile(filepath.Join(dir, "state.json"), 8192)
	if os.IsNotExist(err) {
		return nil
	}
	var status struct{ Route string }
	if err != nil || json.Unmarshal(data, &status) != nil ||
		status.Route != "DIRECT" && status.Route != "INACTIVE" {
		return keenetic.ErrCleanup
	}
	return nil
}

func (a *app) restoreCaptureStatus() {
	if CheckStoredCapture(a.dir) != nil {
		a.cleanupPending = true
		a.conn.message = keenetic.ErrCleanup.Error()
		a.rememberFault("Очистка правил", a.conn.message)
	}
}

func trialDirectOK(ctx context.Context) bool {
	tr := http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}
	defer tr.CloseIdleConnections()
	w := wanVerifier{tr: &tr, timeout: 1800 * time.Millisecond}
	return w.checkTrial(ctx)
}

// The internet path and the VPN must independently pass. A fallback DIRECT
// answer can never validate the selected exit. No provider refresh in cron.
func healthyPaths(ctx context.Context, core probe.GatewaySession, direct func(context.Context) bool) (probe.Result, bool) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	dc := make(chan bool, 1)
	go func() { dc <- direct(ctx) }()
	result := core.CheckHealth(ctx)
	if !result.Accessible() || result.ViaRelay || !core.Alive() {
		return result, false
	}
	select {
	case ok := <-dc:
		return result, ok && ctx.Err() == nil && core.Alive()
	case <-ctx.Done():
		return result, false
	}
}
func (a *app) startHome(ctx context.Context, s *subs.Subscription, c command, resume *homeVPN) (bool, string, error) {
	if !a.eligibleHome(s) || a.vpn != nil || !canProbe(s) || s.Selected == "" || s.Selected != c.ID || c.Text != "br0-home" {
		return false, "", errAction
	}
	// Never promote a temporary diagnostic listener to a home gateway.
	if a.conn.core != nil {
		return false, "", errAction
	}
	changed, _, err := a.sessionAction(ctx, s, command{Action: "start", ID: s.Selected})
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
		v = &homeVPN{reconnect: c.Reconnect, capture: func(ctx context.Context) (forwarding, error) { return a.trial.ForSession(a.conn.core).Forward(ctx) }}
		v.initWAN()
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
	inbox := make(chan ndmRequest)
	v.ndmInbox = inbox
	tun := v.network != nil && v.network.Mode == "tun"
	return watchdog.StartWithSyncFirewall(func(parent context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if parent.Err() == nil && !a.closing && a.vpn == v {
			a.checkHome(parent, v, false)
		}
	}, func(ctx context.Context) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.firewallEvent(ctx, v)
	}, func(ctx context.Context) bool {
		return tun && a.dispatchTUN(ctx, v, inbox)
	}, true)
}

// A firmware notification must never start a stopped VPN, widen its scope,
// measure the subscription or postpone a scheduled safety check.
func (a *app) firewallEvent(ctx context.Context, v *homeVPN) {
	if ctx.Err() != nil || a.closing || a.vpn != v || v.link == nil || v.network == nil || v.network.Mode != "tun" {
		return
	}
	if _, real := v.link.(*keenetic.Forward); real {
		check, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		a.syncTUN(check, v)
		return
	}
	f, ok := v.link.(interface{ CheckFirewall() error })
	if !ok {
		return
	}
	err := f.CheckFirewall()
	if err == nil {
		return
	}
	s := a.lib.Current()
	core, ok := a.conn.core.(probe.GatewaySession)
	if !ok || !canProbe(s) || !v.jobs.Alive() || !core.Alive() || !v.link.Valid() {
		a.suspend(v, "Не удалось подтвердить защиту TUN.")
		return
	}
	if !v.reconnect || !errors.Is(err, keenetic.ErrHooks) || !v.matchesCapture(s, a.conn.expires) {
		a.suspend(v, "Правила TUN изменились.")
		return
	}
	if outcome := a.repairInPlace(ctx, v, core, err); outcome != "" {
		// The packet gates and previous HTTPS check retain their deadlines.
		// No new traffic snapshot was taken by this event.
		v.clearUDP()
		a.record(outcome + "Событие Keenetic. " + keenetic.HookReason(err))
		return
	}
	a.record("Событие Keenetic. " + keenetic.HookReason(err))
	if err := a.restoreForwarding(ctx, v, s, core); err != nil {
		if errors.Is(err, keenetic.ErrCleanup) {
			a.stop(keenetic.ErrCleanup.Error())
		} else {
			a.suspend(v, repairFailure(err))
		}
		return
	}
	a.record("Правила TUN восстановлены по событию роутера. Узел VPN сохранён.")
}

// Only report a change if the panel actually wrote missing rules AND
// revalidated the complete path. The router can finish a reload on its own.
func (a *app) repairInPlace(ctx context.Context, v *homeVPN, core probe.Session, cause error) string {
	active, ok := v.link.(*keenetic.Forward)
	if !ok || v.network == nil || v.network.Mode != "tun" {
		return ""
	}
	added, verified := active.RepairFirewallChecked(ctx, cause, func() bool {
		return a.captureReady(v, core) == nil
	})
	if !verified {
		return ""
	}
	if added > 0 {
		return restoredTUN
	}
	return recheckTUN
}

// A failed router operation may return a nil *keenetic.Forward wrapped
// in the forwarding interface. It owns no rules and must not be closed.
func (v *homeVPN) checkedCapture(ctx context.Context) (forwarding, error) {
	link, err := v.capture(ctx)
	if f, ok := link.(*keenetic.Forward); ok && f == nil {
		link = nil
	}
	if err == nil && link == nil {
		err = keenetic.ErrConflict
	}
	if err == nil && !link.Valid() {
		err = keenetic.ErrExpired
	}
	if err != nil {
		if link != nil && link.Close() != nil {
			return nil, keenetic.ErrCleanup
		}
		return nil, err
	}
	return link, nil
}

// The same schedule spans boot, active traffic and pauses with no core.
// Wait once for its exit, independently of any one process's lifetime.
func (a *app) watchSchedule(v *homeVPN) {
	if v.watchingJobs {
		return
	}
	jobs := v.jobs
	done := jobs.Done()
	if done == nil {
		return
	}
	v.watchingJobs = true
	go func() {
		<-done
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.closing && a.vpn == v && v.jobs == jobs {
			a.scheduleStopped(v)
		}
	}()
}

// During shutdown cron can exit before the panel receives SIGTERM.
// Keep only a previously saved wait with no core or packet gates. Do
// not silently re-arm a failed active session or create a new schedule.
func (a *app) scheduleStopped(v *homeVPN) {
	if a.vpn != v || v.scheduleLost {
		return
	}
	if !v.waitSaved || v.link != nil || a.conn.core != nil {
		a.stop("Планировщик защиты остановлен. VPN отключён.")
		return
	}
	v.scheduleLost = true
	a.conn.message = "Планировщик остановлен. Проверки приостановлены. Перезапустите панель или отмените восстановление."
	a.rememberFault("Автозапуск", a.conn.message)
	a.record(a.conn.message)
}

// Both modes must own a live cron schedule before opening the packet gates.
func (a *app) activateGateway(ctx context.Context, s *subs.Subscription, core probe.GatewaySession, v *homeVPN, fresh, changed bool) (bool, string, error) {
	abort := func(e error) (bool, string, error) {
		// During a retry the capture may already be open when the new
		// process dies or its lease expires. Keep the existing scheduler
		// only after closing this capture and replacing the active marker.
		if !fresh && a.vpn == v && v.link != nil && v.network != nil && v.reconnect && v.jobs.Alive() &&
			(errors.Is(e, errGatewayUnavailable) || errors.Is(e, keenetic.ErrExpired) || errors.Is(e, context.DeadlineExceeded)) {
			cleanup := a.detachForRetry(v, e.Error())
			if cleanup == nil {
				return false, "", e
			}
			e = cleanup
		}
		if !fresh && errors.Is(e, context.Canceled) {
			a.stop("Восстановление отменено. VPN выключен.")
		} else {
			a.stop(e.Error())
		}
		a.live = nil
		return false, "", e
	}
	if fresh {
		job, e := a.startChecks(v)
		if e != nil {
			return abort(e)
		}
		v.jobs = job
	}
	if !v.jobs.Alive() {
		if fresh {
			v.jobs.Close()
		}
		return abort(watchdog.ErrUnavailable)
	}
	link, e := v.checkedCapture(ctx)
	if e != nil {
		if fresh {
			v.jobs.Close()
		}
		return abort(e)
	}
	v.link = link
	v.last = time.Now().Unix()
	a.vpn = v
	activationError := func() error {
		switch {
		case !link.Valid():
			return keenetic.ErrExpired
		case !v.jobs.Alive():
			return watchdog.ErrUnavailable
		case !canProbe(s):
			return errAction
		case !core.Alive():
			return errGatewayUnavailable
		case !fresh && ctx.Err() != nil:
			return ctx.Err()
		case ctx.Err() != nil:
			return errors.New("Включение VPN прервано. Проверьте состояние подключения.")
		}
		return nil
	}
	if err := activationError(); err != nil {
		return abort(err)
	}
	if v.network != nil {
		if fresh && a.storeOptions(*v.network) != nil {
			return abort(errDisk)
		}
		if v.network.AutoStart {
			if err := a.armBoot(s, v); err != nil {
				return abort(err)
			}
		}
		// Saving options can block on slow storage even with boot resume off.
		// Do not advertise a session whose lease expired during the write.
		if err := activationError(); err != nil {
			return abort(err)
		}
	}
	v.booting = false
	v.retryAt = time.Time{}
	v.unverifiedFilter = false
	a.cleanupPending = false
	if !fresh {
		a.trialMu.Lock()
		a.retryActive = true
		a.trialMu.Unlock()
	}
	// checked belongs to the HTTPS probe. Admission can happen later,
	// especially while the router is installing the packet rules.
	a.lastConfirmedAt = v.last
	v.memberAtLaunch = s.Member
	v.sampleUDP(true)
	a.watchSchedule(v)
	// A stale event from an earlier activation cannot stop a later one.
	jobs := v.jobs
	go func() {
		<-core.Done()
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.vpn != v || a.conn.core != core || v.jobs != jobs || a.closing {
			return
		}
		if !jobs.Alive() {
			a.stop("Планировщик защиты остановлен. VPN отключён.")
			return
		}
		a.coreFailure(v)
	}()
	return changed, "", nil
}

func (a *app) checkHome(ctx context.Context, v *homeVPN, manual bool) {
	if a.vpn != v {
		return
	}
	s := a.lib.Current()
	if v.link == nil {
		// A browser recheck must not spend a retry or tie a pending
		// launch to the lifetime of a tab. Only cron owns this attempt.
		if !manual {
			a.retryHome(ctx, v)
		}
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
	measurement, ok := a.watchedPaths(ctx, v, core)
	if !ok {
		if ctx.Err() != nil || !core.Alive() {
			a.suspend(v, "Проверка прервана.")
		} else if measurement.Accessible() && !measurement.ViaRelay {
			a.suspend(v, "Не подтверждён прямой доступ в интернет. VPN отключён.")
		} else {
			a.pauseGateway(v, accessProblem(measurement).Error(), a.conn.best)
		}
		return
	}
	// Check the actual route once, AFTER both probes. Mihomo can switch
	// AUTO_OUT to DIRECT while its forced VLESS probe is still succeeding.
	if err := verifyGatewayPath(ctx, core); err != nil {
		switch {
		case errors.Is(err, errGatewayDirect):
			a.pauseGateway(v, errGatewayDirect.Error(), a.conn.best)
		case !core.Alive():
			a.coreFailure(v)
		case ctx.Err() != nil:
			a.gatewayFailure(v, "Проверка маршрута VPN прервана.")
		case errors.Is(err, probe.ErrTUN):
			a.gatewayFailure(v, "Не подтверждена готовность интерфейса TUN.")
		default:
			a.gatewayFailure(v, "Процесс ядра запущен, но маршрут VPN не подтверждён.")
		}
		return
	}
	// A scheduler can exit while the two HTTPS probes are outstanding.
	// Do not grant a new lease while the exit handler waits for a.mu.
	if !v.jobs.Alive() || !canProbe(s) {
		a.stop("Истекло время защиты или срок подписки. VPN выключен.")
		return
	}
	if ctx.Err() != nil || !core.Alive() || !v.link.Valid() {
		a.suspend(v, "Проверка прервана.")
		return
	}
	replaced := false
	repaired := false
	renew := func() error {
		if active, ok := v.link.(*keenetic.Forward); ok && v.network != nil {
			return active.RenewChecked(func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return a.captureReady(v, core)
			})
		}
		return v.link.Renew()
	}
	// If NDM could not validate the path, a successful HTTPS request
	// alone cannot clear that warning. Recheck before renewing the gates.
	var err error
	a.noteMissedNDM(v)
	if v.unverifiedFilter {
		if active, ok := v.link.(*keenetic.Forward); ok {
			check, cancel := context.WithTimeout(ctx, 2*time.Second)
			n, reason := active.SyncTUN(check, func() bool { return a.captureReady(v, core) == nil })
			expired := check.Err() != nil
			cancel()
			if n > 0 {
				v.clearUDP()
				repaired = true
			}
			if reason != "" || expired {
				err = keenetic.ErrHooks
			}
		}
	}
	if err == nil {
		err = renew()
	}
	// A reload can remove only the route or policy while leaving both
	// leases intact. Reconcile at most once, only after healthy WAN, VPN
	// and core checks. Never retry a partial lease write or a scope conflict.
	if keenetic.TUNLookupFailed(err) && v.network != nil && v.network.Mode == "tun" &&
		v.reconnect && v.link.Valid() && !v.filterPending() && ctx.Err() == nil {
		if active, ok := v.link.(*keenetic.Forward); ok && a.captureReady(v, core) == nil {
			check, cancel := context.WithTimeout(ctx, 2*time.Second)
			n, verified := active.RestoreTUNRoute(check, err, func() bool { return a.captureReady(v, core) == nil })
			valid := verified && check.Err() == nil
			cancel()
			if valid {
				previous := err
				err = renew()
				if err == nil {
					source, result := "Плановая проверка. ", recheckTUN
					if manual {
						source = "Ручная проверка. "
					}
					if n > 0 {
						result, repaired = restoredTUN, true
					}
					a.record(result + source + keenetic.HookReason(previous))
				}
			}
		}
	}
	if errors.Is(err, keenetic.ErrHooks) && v.network != nil && (v.network.Mode == "tun" || v.network.Mode == "tproxy") &&
		v.reconnect && v.capture != nil && v.link.Valid() && v.jobs.Alive() && core.Alive() &&
		v.matchesCapture(s, a.conn.expires) && ctx.Err() == nil {
		// The core and the WAN just passed HTTPS. Only recreate a lost
		// firewall path, never retry a failed traffic test or expired lease.
		source := "Плановая проверка. "
		if manual {
			source = "Ручная проверка. "
		}
		reason := source + keenetic.HookReason(err)
		outcome := a.repairInPlace(ctx, v, core, err)
		if outcome != "" {
			// Only the scheduled watchdog may refresh the leases, after
			// repeating path, counter, traffic and expiry checks.
			if ctx.Err() != nil || !core.Alive() || !v.jobs.Alive() {
				err = keenetic.ErrExpired
			} else {
				err = renew()
			}
		} else {
			a.record(reason)
			err = a.restoreForwarding(ctx, v, s, core)
			replaced = err == nil
		}
		if err == nil {
			repaired = true
			mode := "TUN"
			if v.network.Mode == "tproxy" {
				mode = "TProxy"
			}
			if replaced {
				a.record("Правила " + mode + " восстановлены. Узел VPN сохранён.")
			} else {
				a.record(outcome + reason)
			}
		}
	}
	if err != nil {
		if errors.Is(err, errGatewayUnavailable) && !core.Alive() {
			a.coreFailure(v)
			return
		}
		if errors.Is(err, watchdog.ErrUnavailable) || errors.Is(err, errAction) || errors.Is(err, errCatalogChanged) {
			a.stop(repairFailure(err))
			return
		}
		if errors.Is(err, keenetic.ErrCheck) {
			a.suspend(v, repairFailure(err))
			return
		}
		// A failed lease refresh always tears down the old session. Only
		// verified cleanup permits a fresh preflight. A conflict during
		// that new preflight is terminal (see retryHome).
		if v.network != nil {
			if errors.Is(err, keenetic.ErrCleanup) {
				a.stop(keenetic.ErrCleanup.Error())
				return
			}
			a.suspend(v, repairFailure(err))
			return
		}
		a.stop("Не удалось продлить защиту. VPN отключён.")
		return
	}
	// A renewal may wait on the firmware's firewall lock. Recheck ownership
	// before publishing the sample or counting a successful interval.
	if !v.jobs.Alive() || !canProbe(s) {
		a.stop("Защита остановлена или срок подписки истёк. VPN выключен.")
		return
	}
	if !core.Alive() {
		a.coreFailure(v)
		return
	}
	if !v.link.Valid() || ctx.Err() != nil {
		a.suspend(v, "Продление защиты не подтверждено вовремя.")
		return
	}
	// A replacement has a newer HTTPS sample, taken with the old gates closed.
	v.unverifiedFilter = false
	if !replaced {
		a.confirm(s.Selected, measurement)
		v.last = a.conn.checked
		a.lastConfirmedAt = v.last
		v.sampleUDP(repaired)
	}
	// Repeated clicks must never replenish the reconnect budget. Only
	// consecutive healthy scheduled checks establish a stable session.
	if !manual && !replaced && v.stable < 4 {
		v.stable++
		if v.stable == 4 {
			v.endpointDNS.Stable()
			v.waits = 0
			v.failures = 0
			v.restarted = false
		}
	}
}

// Never patch a live firewall piecemeal. Close both gates and require a
// verified cleanup before using the same scoped capture as the first start.
// The old closed handle stays attached until replacement so suspend/stop
// can still do their normal idempotent cleanup on every failure path.
func (a *app) restoreForwarding(parent context.Context, v *homeVPN, s *subs.Subscription, core probe.GatewaySession) error {
	// TProxy has no tunnel counters. Do not sample or carry TUN traffic
	// across a TProxy replacement. Both modes reuse the pinned capture.
	var oldTUN *keenetic.Forward
	if v.network.Mode == "tun" {
		oldTUN, _ = v.link.(*keenetic.Forward)
	}
	if oldTUN != nil {
		if err := oldTUN.BeforeRepair(); err != nil {
			return err
		}
	}
	if !v.link.Valid() {
		return keenetic.ErrExpired
	}
	v.clearUDP()
	if v.link.Close() != nil {
		return keenetic.ErrCleanup
	}
	// A full rebuild opens a direct interval even if the same core survives.
	v.interruptedAt = time.Now()
	v.stable = 0
	// Both old gates are now closed. Only here allow up to one watchdog
	// interval for verification and installation. healthyPaths still has
	// its own 8 s ceiling. Never extend the old lease or caller's deadline.
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	// The capture is closed but this is still the active run. Let an
	// explicit stop interrupt probing without accepting a stale "cancel
	// pending" command from before this run was admitted.
	a.trialMu.Lock()
	a.retryRun, a.cancelRetry, a.retryActive = a.currentRun(), cancel, true
	a.trialMu.Unlock()
	defer func() {
		cancel()
		a.trialMu.Lock()
		a.retryRun, a.cancelRetry, a.retryActive = "", nil, false
		a.trialMu.Unlock()
	}()
	// The old lease was deliberately closed. A failure from now on need
	// not mean that a lease expired. Keep the actual reason for the UI.
	ready := func() error {
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case a.closing || a.vpn != v || v.capture == nil:
			return context.Canceled
		case !v.jobs.Alive():
			return watchdog.ErrUnavailable
		case a.conn.core != core || !core.Alive():
			return errGatewayUnavailable
		case !v.matchesCapture(s, a.conn.expires):
			return errCatalogChanged
		case s.Expires != 0 && s.Expires <= time.Now().Unix()+int64(keenetic.LeaseTime/time.Second):
			return subs.ErrExpired
		case !canProbe(s):
			return errAction
		}
		return nil
	}
	if err := ready(); err != nil {
		return err
	}
	measurement, ok := healthyPaths(ctx, core, v.direct)
	if err := ready(); err != nil {
		return err
	}
	// A firmware reload can also interrupt an in-flight TLS handshake.
	// At this point both gates are already closed and the old lease is
	// unusable. Give this same process one more chance, never a new exit.
	// Preserve the original deadline and time for route and capture checks.
	if !ok && measurement.Problem == probe.Timeout && !measurement.ViaRelay && v.reconnect {
		deadline, _ := ctx.Deadline()
		if time.Until(deadline) >= 5*time.Second {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(350 * time.Millisecond):
			}
			if err := ready(); err != nil {
				return err
			}
			retry, stop := context.WithDeadline(ctx, deadline.Add(-3*time.Second))
			measurement, ok = healthyPaths(retry, core, v.direct)
			ok = ok && retry.Err() == nil
			stop()
			if err := ready(); err != nil {
				return err
			}
			if ok {
				a.record("Повторная HTTPS-проверка после изменения правил прошла. Перехват ещё не подтверждён.")
			}
		}
	}
	if !ok {
		if measurement.Accessible() && !measurement.ViaRelay {
			return errDirectCheck
		}
		return accessProblem(measurement)
	}
	if err := verifyGatewayPath(ctx, core); err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	next, err := v.checkedCapture(ctx)
	if err != nil {
		return err
	}
	v.link = next
	if oldTUN != nil {
		current, ok := next.(*keenetic.Forward)
		if !ok || current.ResumeTraffic(oldTUN) != nil {
			return keenetic.ErrCheck
		}
	}
	if err := ready(); err != nil {
		return err
	}
	if !next.Valid() {
		return keenetic.ErrExpired
	}
	a.confirm(s.Selected, measurement)
	v.last = a.conn.checked
	a.lastConfirmedAt = v.last
	v.sampleUDP(true)
	v.finishInterruption()
	return nil
}

// Only known local messages may reach the persistent event log.
func repairFailure(err error) string {
	const direct = " Защита VPN не подтверждена."
	switch {
	case errors.Is(err, context.Canceled):
		return "Восстановление правил прервано." + direct
	case errors.Is(err, context.DeadlineExceeded):
		return "Истекло время восстановления правил." + direct
	case errors.Is(err, watchdog.ErrUnavailable):
		return "Планировщик защиты остановлен." + direct
	case errors.Is(err, subs.ErrExpired):
		return "Срок подписки недостаточен для продления защиты." + direct
	case errors.Is(err, errAction):
		return "Подписка недоступна для проверки." + direct
	case errors.Is(err, keenetic.ErrExpired):
		return keenetic.ErrExpired.Error()
	case errors.Is(err, keenetic.ErrGateMismatch):
		return keenetic.ErrGateMismatch.Error() + direct
	case errors.Is(err, keenetic.ErrLeaseWrite):
		return keenetic.ErrLeaseWrite.Error() + direct
	case errors.Is(err, keenetic.ErrHooks):
		return keenetic.HookReason(err) + direct
	case errors.Is(err, keenetic.ErrHomeIPv6):
		return "На br0 обнаружен IPv6. Режим VPN поддерживает только IPv4." + direct
	case errors.Is(err, keenetic.ErrConflict):
		return "Не подтверждены интерфейс, службы или маршрут VPN." + direct
	case errors.Is(err, keenetic.ErrCheck):
		return keenetic.TrafficReason(err) + direct
	}
	return recoveryHint(err) + direct
}

func (a *app) coreFailure(v *homeVPN) {
	a.gatewayFailure(v, "Ядро не отвечает.")
}

func (a *app) gatewayFailure(v *homeVPN, reason string) {
	if v.network == nil && (v.restarted || !v.link.Valid()) {
		a.stop(reason)
		return
	}
	v.restarted = true
	a.suspend(v, reason)
}

func (a *app) suspend(v *homeVPN, reason string) {
	// A local firewall reset, expired lease or a failed direct path says
	// nothing about the health of the last verified VLESS exit.
	a.pauseGateway(v, reason, "")
}

func (a *app) pauseGateway(v *homeVPN, reason, failedExit string) {
	if a.vpn != v || v.link == nil {
		return
	}
	// Only an explicitly configured network may start a fresh session
	// after lease expiry. The old link is never renewed or reused.
	a.rememberFault("Контроль VPN", reason)
	if v.failures >= maxAttempts {
		a.stop("Лимит повторов исчерпан. " + reason + " Проверьте сервер и запустите VPN вручную.")
		return
	}
	if !v.reconnect || !v.jobs.Alive() || !canProbe(a.lib.Current()) ||
		v.network == nil && (v.tunClient.IsValid() || !v.link.Valid()) {
		a.stop(reason)
		return
	}
	if err := a.detachForRetry(v, reason); err != nil {
		a.record(reason)
		a.stop(err.Error())
		return
	}
	v.failedExit = failedExit
	if failedExit != "" {
		v.endpointDNS.Failed()
	}
	delay := 10 * time.Second
	if v.failures > 0 {
		delay = retryDelay(v.failures)
	}
	v.retryAt = time.Now().Add(delay)
	a.saveHomeEvent(reason)
}

// Called with a.mu held and a live handle. The caller must stop on any
// error. Keep both retry budgets, the requested device scope and run ID.
func (a *app) detachForRetry(v *homeVPN, reason string) error {
	v.clearUDP()
	err := v.link.Close()
	v.link = nil
	if err != nil {
		return keenetic.ErrCleanup
	}
	if v.interruptedAt.IsZero() {
		v.interruptedAt = time.Now()
	}
	if a.conn.core != nil {
		a.conn.core.Stop()
	}
	a.conn = connection{message: reason}
	a.live = nil
	v.stable = 0
	if v.network != nil && v.network.AutoStart {
		if !v.reconnect || !v.network.Reconnect || v.failures >= maxAttempts {
			return a.disarmBoot()
		}
		// Cover the gap before cron's first WAN check, including a power
		// loss just after verified teardown. This never arms a fresh start.
		return a.saveWANWait(v)
	}
	return nil
}

// Count one interval even if a failed rule replacement was followed by
// several reconnect attempts. These totals live only for this manual run.
func (v *homeVPN) finishInterruption() {
	if v.interruptedAt.IsZero() {
		return
	}
	v.directTime += time.Since(v.interruptedAt)
	v.interruptedAt = time.Time{}
	v.recoveries++
}

func retryDelay(failures int) time.Duration {
	return time.Duration(15<<min(failures, 4)) * time.Second
}

// Memory pressure and sleeping devices have a finite budget. An offline
// managed network waits for WAN separately, without spending a launch.
func (a *app) waitForNetwork(v *homeVPN, stage, reason string) {
	v.waits++
	a.rememberFault(stage, reason)
	if v.waits >= maxPrerequisites || !v.reconnect {
		a.stop(reason + " VPN выключен. После восстановления запустите его вручную.")
		return
	}
	if v.waitSaved {
		// The catalog hold has elapsed. Preserve finite prerequisite
		// budgets while a phone sleeps or memory is unavailable.
		var due int64
		if v.catalogFailures > 0 {
			due = time.Now().Add(retryDelay(v.waits)).Unix() + 1
		}
		if err := a.writeWait(v, v.catalogFailures, due); err != nil {
			a.noteFailure(err)
			a.stop("Восстановление отменено. " + recoveryHint(err))
			return
		}
	}
	a.record(reason)
	v.retryAt = time.Now().Add(retryDelay(v.waits))
	a.conn.message = reason + " VPN выключен до следующей проверки."
}

// While waiting, no rules or core are left running. Retry only from the
// existing cron callback and never promote an unverified profile.
func (a *app) retryHome(parent context.Context, v *homeVPN) {
	if a.vpn != v || v.stopped || v.link != nil || parent.Err() != nil {
		return
	}
	s := a.lib.Current()
	if v.scheduleLost || !v.jobs.Alive() {
		a.scheduleStopped(v)
		return
	}
	if a.closing || v.tunClient.IsValid() && v.network == nil ||
		!v.booting && (!v.reconnect || v.network != nil && !v.network.Reconnect) {
		a.stop("Автоподключение остановлено. VPN выключен.")
		return
	}
	if !canProbe(s) || v.network != nil && (v.subscription != s.ID || v.profile != s.Selected) {
		reason := "Подписка или выбранный профиль недоступны. Проверьте выбор перед запуском VPN."
		if s != nil && s.Status() == "expired" {
			reason = "За время ожидания истёк срок подписки. Обновите её и запустите VPN вручную."
		}
		a.rememberFault("Подписка", reason)
		a.stop(reason)
		return
	}
	if v.failures >= maxAttempts {
		a.stop("Лимит повторов исчерпан. Проверьте выбранный сервер и запустите VPN вручную.")
		return
	}
	if v.network != nil && v.memberAtLaunch != s.Member {
		a.rememberFault("Профиль", errMember.Error())
		a.stop("Сервер внутри профиля изменился. Проверьте выбор и запустите VPN вручную.")
		return
	}
	if time.Now().Before(v.retryAt) {
		return
	}
	if !a.leaveCatalogStandby(v) {
		return
	}
	timeout := 25 * time.Second
	if v.network != nil {
		timeout = 55 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	// Only interruptRetry cancels this child independently of cron while
	// the attempt is in progress. Drivers can translate cancellation into
	// a device, profile or controller error. Let stop/shutdown finish the
	// detached run under a.mu without recording a spurious failed launch.
	interrupted := func() bool {
		return ctx.Err() == context.Canceled && parent.Err() == nil
	}
	a.trialMu.Lock()
	a.cancelRetry = cancel
	a.retryRun = a.currentRun()
	a.retryWAN = true
	a.retryActive = false
	a.trialMu.Unlock()
	defer func() {
		cancel()
		a.trialMu.Lock()
		a.cancelRetry = nil
		a.retryRun = ""
		a.retryWAN = false
		a.retryActive = false
		a.trialMu.Unlock()
	}()
	// A prolonged outage must not exhaust the memory/device wait budget
	// during boot. Check WAN before enumeration or any provider access.
	if !v.direct(ctx) {
		if ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			if v.checkOutage {
				// A cancelled or incomplete check is not evidence that the
				// Internet was unavailable during a panel-only restart.
				sample := v.wan.last.Load()
				if ctx.Err() != nil || sample == nil || sample.Site != "" || sample.Attempts != len(wanSites) {
					a.stop("Обрыв не подтверждён. После перезапуска панели запустите VPN вручную.")
					return
				}
				v.checkOutage = false
			}
			if v.network != nil && v.reconnect && v.network.Reconnect {
				a.waitForWAN(v)
			} else {
				a.waitForNetwork(v, "WAN", errDirectCheck.Error())
			}
		}
		return
	}
	if ctx.Err() != nil || a.closing || v.stopped {
		return
	}
	if v.checkOutage {
		a.stop("Интернет доступен. После обычного перезапуска панели запустите VPN вручную.")
		return
	}
	if !v.jobs.Alive() {
		a.scheduleStopped(v)
		return
	}
	if !canProbe(s) {
		a.stop("Срок подписки истёк. VPN выключен.")
		return
	}
	if !a.leaveWANWait(v) {
		return
	}
	a.trialMu.Lock()
	a.retryWAN = false
	a.trialMu.Unlock()
	// Inspect available memory only when the network is ready. Refuse
	// an unsafe launch before parsing a potentially large provider reply.
	if v.network != nil && probe.LaunchLimits().Low {
		a.waitForNetwork(v, "Память", probe.ErrMemory.Error())
		return
	}
	// A phone may have gone to sleep or changed its DHCP address while
	// offline. Revalidate its original IP/MAC before spending a launch.
	// Do not enumerate the whole LAN on a normal full-home reconnect.
	if v.booting && v.capture == nil || v.network != nil && v.network.Scope == "client" && v.clientMAC != "" {
		bind := a.bindRetry
		if bind == nil {
			bind = a.bindNetwork
		}
		if err := bind(ctx, v); err != nil {
			if interrupted() && !errors.Is(err, keenetic.ErrCleanup) {
				return
			}
			if errors.Is(err, keenetic.ErrPeer) {
				a.waitForNetwork(v, "Устройства", "Выбранные устройства не подтверждены. Проверьте подключение к Wi-Fi и адрес устройства.")
				return
			}
			a.noteFailure(err)
			a.stop("Восстановление отменено. " + recoveryHint(err))
			return
		}
	}
	if ctx.Err() != nil || !v.jobs.Alive() {
		return
	}
	if err := a.reserveCatalog(v, s); err != nil {
		a.noteFailure(err)
		a.stop("Восстановление отменено. " + recoveryHint(err))
		return
	}
	v.failures++
	before := *s
	booting := v.booting
	a.vpn = nil
	var e error
	if v.network != nil {
		_, _, e = a.connectNetwork(ctx, s, v, false)
	} else {
		_, _, e = a.startHome(ctx, s, command{Action: "homeStart", ID: s.Selected, Text: "br0-home"}, v)
	}
	// Provider verification can clear an error or renew the expiry even if
	// the subsequent core launch fails. Use the same persistence threshold
	// as manual starts, without writing usage counters on every retry.
	if !transientCheck("networkStart", &before, s) {
		a.lib.Revision = subs.ID()
		if a.lib.Save(a.dir) != nil {
			if errors.Is(e, keenetic.ErrCleanup) {
				a.record(errDisk.Error())
			} else {
				e = errDisk
			}
		}
	}
	// A terminal activation failure already released the schedule. Its
	// Done channel may still be open, and its link may already be nil.
	// Never infer ownership from either of those observations alone.
	if v.stopped {
		return
	}
	if e == nil && a.vpn == v && v.link != nil {
		// Metadata sync can outlive the new process or lease. Its exit
		// notification also needs a.mu, so check before reporting success.
		switch {
		case !v.jobs.Alive():
			a.stop("Планировщик защиты остановлен. VPN отключён.")
			return
		case errors.Is(ctx.Err(), context.Canceled):
			a.stop("Переподключение отменено.")
			return
		case !canProbe(s):
			a.stop("Подписка недоступна. VPN отключён.")
			return
		case a.conn.core == nil || !a.conn.core.Alive():
			a.coreFailure(v)
			return
		case !v.link.Valid():
			a.suspend(v, keenetic.ErrExpired.Error())
			return
		case ctx.Err() != nil:
			a.suspend(v, "Истекло время переподключения.")
			return
		}
		if v.network != nil {
			if booting {
				a.record(strings.ToUpper(v.network.Mode) + " включён после перезапуска с выбранным сервером")
			} else {
				a.record("Соединение восстановлено с выбранным сервером")
			}
		}
		v.finishInterruption()
		return
	}
	if a.vpn == nil {
		a.vpn = v
	}
	if !v.jobs.Alive() && !errors.Is(e, keenetic.ErrCleanup) {
		a.stop("Планировщик защиты остановлен. VPN отключён.")
		return
	}
	if interrupted() && v.link == nil && a.conn.core == nil && canProbe(s) &&
		!errors.Is(e, keenetic.ErrCleanup) && !errors.Is(e, errDisk) {
		return
	}
	if e == nil {
		e = errGatewayUnavailable
	}
	if !errors.Is(e, context.Canceled) {
		a.noteFailure(e)
	}
	if errors.Is(e, keenetic.ErrCleanup) {
		// Preserve UNKNOWN even when the failed capture returned no handle.
		a.stop(keenetic.ErrCleanup.Error())
		return
	}
	// Only the catalog fetch can produce this wrapper. A resolver error
	// later in core startup still consumes the original engine budget.
	var temporary *catalogUnavailable
	if errors.As(e, &temporary) && v.network != nil && v.link == nil && a.conn.core == nil &&
		v.reconnect && v.network.Reconnect && canProbe(s) && v.ownsSelection(s) {
		v.failures--
		a.waitForCatalog(v, temporary)
		return
	}
	if !v.reconnect || v.failures >= maxAttempts || !v.jobs.Alive() || !canProbe(s) ||
		errors.Is(e, errMember) || errors.Is(e, errUnsupportedNode) || errors.Is(e, probe.ErrRoutes) || errors.Is(e, errGuardMode) ||
		errors.Is(e, routing.ErrRegionPair) ||
		errors.Is(e, subs.ErrDenied) || errors.Is(e, subs.ErrNotFound) || errors.Is(e, subs.ErrRedirect) ||
		errors.Is(e, subs.ErrAddress) || errors.Is(e, subs.ErrTLS) || errors.Is(e, subs.ErrLimit) ||
		errors.Is(e, subs.ErrFormat) || errors.Is(e, subs.ErrXrayFormat) || errors.Is(e, subs.ErrHTML) ||
		errors.Is(e, errDisk) || errors.Is(e, errAction) || errors.Is(e, probe.ErrProfile) || errors.Is(e, subs.ErrExpired) ||
		errors.Is(e, errCatalogChanged) || errors.Is(e, errLocalCatalog) ||
		errors.Is(e, keenetic.ErrConflict) || errors.Is(e, probe.ErrGatewayPort) {
		a.stop("Переподключение остановлено. " + recoveryHint(e) + " Проверьте настройки и запустите VPN вручную.")
		return
	}
	if a.conn.core != nil {
		a.stop("Не удалось безопасно восстановить VPN.")
		return
	}
	delay := retryDelay(v.failures)
	if pause := subs.RetryAfter(e); pause > delay {
		v.retryAt = time.Now().Add(pause)
		a.conn.message = "Провайдер попросил отложить повторный запрос подписки. VPN временно выключен."
		return
	}
	v.retryAt = time.Now().Add(delay)
	a.conn.message = recoveryHint(e) + " VPN временно выключен."
}

// Do not expose wrapped errors, provider URLs or local paths to the UI.
func recoveryHint(err error) string {
	var issue *probe.RouteIssue
	if errors.As(err, &issue) && issue != nil {
		return issue.Error()
	}
	switch {
	case errors.Is(err, keenetic.ErrTProxy):
		return "Не удалось применить TProxy для TCP или UDP. Проверьте поддержку TPROXY в Netfilter."
	case errors.Is(err, keenetic.ErrNetfilter):
		return "Не найдены исполняемые ip, iptables или ipset в /opt/sbin. Проверьте Entware."
	case errors.Is(err, probe.ErrTUNRange):
		return "Сеть 198.18.0.0/30 уже занята. Для TUN с Mihomo она должна быть свободна."
	case errors.Is(err, keenetic.ErrHomeIPv6):
		return "На br0 есть IPv6. Такой трафик может пройти мимо VPN, поэтому запуск остановлен."
	case errors.Is(err, errGatewayDirect):
		return errGatewayDirect.Error()
	case errors.Is(err, probe.ErrExitPolicy):
		return probe.ErrExitPolicy.Error()
	case errors.Is(err, probe.ErrProviderResolver):
		return probe.ErrProviderResolver.Error()
	case errors.Is(err, probe.ErrProviderDNS):
		return probe.ProviderDNSMessage(err)
	case errors.Is(err, probe.ErrAddress):
		return "Не удалось получить подходящий IP выбранного узла. Проверьте DNS роутера."
	case errors.Is(err, probe.ErrProfile):
		return "Не удалось применить выбранный профиль. Обновите список или выберите другой профиль."
	case errors.Is(err, context.DeadlineExceeded):
		return "Истекло время проверки подключения."
	case errors.Is(err, subs.ErrDenied):
		return subs.FetchError(err).Error()
	}
	for _, reason := range []error{
		errNodeTimeout, errNodeRefused, errCheckTLS, errCheckHTTP, errCheckTime, probe.ErrPort,
		errGuardMode, errDisk, errCatalogChanged, errLocalCatalog, errGatewayUnavailable, errDirectCheck,
		errMember, errUnsupportedNode, probe.ErrXray, probe.ErrCore, watchdog.ErrUnavailable,
		subs.ErrRedirect, subs.ErrHTML, subs.ErrXrayFormat, subs.ErrLimit,
		probe.ErrMemory, probe.ErrTUN, probe.ErrGatewayPort, probe.ErrCoreSlow,
		probe.ErrCoreHandshake, probe.ErrRoutes, probe.ErrAccess,
		routing.ErrRegionPair, routing.ErrRangeExport, routing.ErrRules, routing.ErrRegion,
		keenetic.ErrConflict, keenetic.ErrCleanup, keenetic.ErrHooks, keenetic.ErrExpired,
		keenetic.ErrGateMismatch, keenetic.ErrLeaseWrite, keenetic.ErrGateRead, keenetic.ErrRouteRead,
		subs.ErrDenied, subs.ErrExpired, subs.ErrDNS, subs.ErrTLS, subs.ErrNetwork,
		subs.ErrRateLimit, subs.ErrTimeout, subs.ErrNotFound, subs.ErrFormat,
	} {
		if errors.Is(err, reason) {
			return reason.Error()
		}
	}
	return "Проверьте выбранный профиль и состояние сети."
}
