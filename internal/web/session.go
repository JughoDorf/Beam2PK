package web

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

const DefaultProxyPort = 17890

type startFunc func(context.Context, subs.Node, int, int64) (probe.Session, probe.Result, error)

type connection struct {
	runID string
	// Normalized node IDs for the running local Xray process, never persisted.
	members   []string
	core      probe.Session
	automatic bool
	checked   int64
	best      string
	viaRelay  bool
	since     int64
	message   string
	expires   int64
	omitted   int
}

func nativeMembers(p subs.Profile, nodes []subs.Node) []string {
	names := make([]string, 0, len(p.Members))
	for _, i := range p.Members {
		if i < 0 || i >= len(nodes) {
			return nil
		}
		names = append(names, nodes[i].Name)
	}
	slices.Sort(names)
	return names
}

func (a *app) stop(message string) {
	if a.vpn != nil {
		v := a.vpn
		v.stopped = true
		v.clearUDP()
		a.vpn = nil
		// SIGTERM preserves an active record or an authorized WAN wait.
		// An explicit stop or terminal failure disarms both.
		if !a.closing && v.network != nil && v.network.AutoStart && a.disarmBoot() != nil {
			const markerError = "VPN выключен. Не удалось удалить отметку автозапуска. Проверьте накопитель."
			if message == keenetic.ErrCleanup.Error() {
				a.record(markerError)
			} else {
				message = markerError
			}
		}
		if v.link != nil && v.link.Close() != nil {
			// A shutdown may preserve a clean session, never permission
			// to retry after an unconfirmed cleanup of the packet gates.
			if a.closing && v.network != nil && v.network.AutoStart && a.disarmBoot() != nil {
				a.record("Не удалось удалить отметку автозапуска. Проверьте накопитель.")
			}
			if message != keenetic.ErrCleanup.Error() {
				a.record(message)
			}
			message = keenetic.ErrCleanup.Error()
		}
		v.link = nil
		if message == keenetic.ErrCleanup.Error() {
			a.cleanupPending = true
			a.rememberFault("Очистка правил", message)
		}
		v.jobs.Close()
		a.live = nil
		if message == "" {
			message = "VPN выключен. Перехват Beam2PK снят."
		}
		a.saveHomeEvent(message)
	} else if message == keenetic.ErrCleanup.Error() {
		// Installation failed before returning a forwarding handle.
		a.cleanupPending = true
		a.rememberFault("Очистка правил", message)
		a.saveHomeEvent(message)
	}
	if a.conn.core != nil {
		a.conn.core.Stop()
	}
	a.conn = connection{message: message}
}
func (a *app) active() bool {
	if a.vpn != nil && !a.vpn.jobs.Alive() {
		a.scheduleStopped(a.vpn)
	}
	if a.conn.core == nil {
		return false
	}
	if a.vpn != nil && a.vpn.link == nil {
		a.stop("Защита остановлена. VPN отключён.")
	} else if a.vpn != nil && !a.vpn.link.Valid() {
		a.suspend(a.vpn, keenetic.ErrExpired.Error())
	} else if a.conn.expires > 0 && time.Now().Unix() >= a.conn.expires {
		a.stop("Срок подписки истёк. Подключение остановлено.")
	} else if !a.conn.core.Alive() {
		if a.vpn != nil {
			a.coreFailure(a.vpn)
			return false
		}
		delete(a.live, a.lib.Current().Selected)
		a.stop("Процесс ядра завершился. Проверьте профиль и повторите подключение.")
	}
	return a.conn.core != nil
}

// A manual start owns one ID even if the core is replaced by automatic
// retries. Neither a catalog revision nor a second-resolution timestamp
// uniquely identifies a user's connection. Only called under a.mu.
func (a *app) currentRun() string {
	if a.clockRun != "" {
		return a.clockRun
	}
	var id *string
	if a.vpn != nil {
		id = &a.vpn.runID
	} else if a.conn.core != nil {
		id = &a.conn.runID
	} else {
		return "idle"
	}
	if *id == "" {
		*id = subs.ID()
	}
	return *id
}

// Read-only freshness calculation shared with WireGuard status. The
// forwarding lease may expire before the usual HTTPS confirmation window.
func (a *app) confirmation(now int64) (int, bool) {
	age := now - a.conn.checked
	ttl := lifetime
	if v := a.vpn; v != nil {
		ttl = int(keenetic.LeaseTime / time.Second)
		if v.link == nil || v.last <= 0 || v.last > now || v.scheduleLost {
			return 0, false
		}
		if v.network != nil && v.subscription != "" {
			s := a.lib.Current()
			if !v.matchesCapture(s, a.conn.expires) || !canProbe(s) || s.Status() == "unknown" {
				return 0, false
			}
		}
		ttl = int(max(int64(0), min(int64(ttl), v.last-a.conn.checked+int64(ttl))))
		if gate, ok := v.link.(interface{ ValidUntil() int64 }); ok {
			left := gate.ValidUntil() - a.conn.checked
			ttl = int(max(int64(0), min(int64(ttl), left)))
		}
	}
	return ttl, !a.cleanupPending && !a.bootStopPending && (a.vpn == nil || !a.vpn.filterPending()) && a.conn.checked > 0 && age >= 0 && age < int64(ttl) &&
		(a.conn.expires <= 0 || a.conn.expires > now)
}

func (a *app) connectionState() obj {
	running := a.active()
	if a.vpn != nil && a.vpn.link != nil {
		a.noteMissedNDM(a.vpn)
	}
	return a.connectionView(running, time.Now().Unix())
}

func (a *app) connectionView(running bool, now int64) obj {
	ttl, fresh := a.confirmation(now)
	confirmed := running && fresh
	status := obj{"running": running, "home": running && a.vpn != nil, "confirmed": confirmed, "checked": a.conn.checked, "automatic": a.conn.automatic,
		"viaRelay": a.conn.viaRelay, "omitted": a.conn.omitted, "since": a.conn.since, "message": a.conn.message}
	status["runID"] = a.currentRun()
	status["validFor"] = ttl
	if a.bootStopPending {
		status["bootStopPending"] = true
		status["message"] = errBootStop.Error()
	}
	if running && a.vpn == nil {
		status["localProbe"] = true
	}
	if a.cleanupPending {
		status["cleanupPending"] = true
		status["route"] = "UNKNOWN"
		status["confirmed"] = false
		status["message"] = keenetic.ErrCleanup.Error()
		// Incomplete cleanup takes precedence over any stale wait data.
		return status
	}
	if a.vpn != nil && a.vpn.link == nil {
		status["booting"] = a.vpn.booting
		status["route"] = "DIRECT"
		status["retryAt"] = a.vpn.retryAt.Unix()
		status["attempt"] = a.vpn.failures
		if a.vpn.catalogFailures > 0 && a.conn.message == catalogWaiting {
			status["catalogFailures"] = a.vpn.catalogFailures
			status["catalogLimit"] = maxCatalogChecks
		}
		status["waits"] = a.vpn.waits
		status["waitSaved"] = a.vpn.waitSaved
		status["scheduleLost"] = a.vpn.scheduleLost
		status["checkOutage"] = a.vpn.checkOutage
		if wait := a.vpn.wanWait; !wait.since.IsZero() {
			status["wanSince"] = wait.since.Unix()
			status["wanSlow"] = wait.misses == slowWAN
		}
	}
	if a.vpn != nil {
		status["reconnect"] = a.vpn.reconnect
		if a.vpn.network != nil {
			status["home"] = running && a.vpn.network.Scope == "home"
			status["network"] = a.vpn.network
		}
		if a.vpn.tunClient.IsValid() {
			status["home"] = false
			status["tunClient"] = a.vpn.tunClient.String()
		}
	}
	if a.vpn != nil && a.vpn.link != nil {
		if id := a.vpn.udp.capture; id != "" {
			status["captureID"] = id
		}
		status["guardChecked"] = a.vpn.last
		status["guardSeconds"] = 15
		status["route"] = "UNKNOWN"
		// A hook can exhaust its deadline while this status is assembled
		// under a.mu. Never return PROXY together with a pending warning.
		if a.vpn.filterPending() {
			status["message"] = ndmUnverified
			status["confirmed"] = false
		} else if confirmed {
			status["route"] = "PROXY"
		}
	}
	return status
}

// A trial holds a.mu until its gates have been removed. Signal cancellation
// first, then let stop/shutdown wait for normal cleanup under the lock.
func (a *app) interruptTrial() {
	a.trialMu.Lock()
	defer a.trialMu.Unlock()
	if a.cancelTrial != nil {
		a.cancelTrial()
	}
}

func (a *app) interruptRetry(runID string, pendingOnly bool) bool {
	a.trialMu.Lock()
	defer a.trialMu.Unlock()
	// A stale browser must not cancel a newer attempt before the command
	// can acquire a.mu. Shutdown and --vpn-off remain unconditional.
	if a.cancelRetry != nil && (!pendingOnly || !a.retryActive) && (runID == "" || a.retryRun == runID) {
		a.cancelRetry()
		return true
	}
	return false
}

// Shutdown does not affect any other VPN application.
func (a *app) Shutdown() {
	a.interruptTrial()
	a.interruptRetry("", false)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closing = true
	if a.clockJob != nil {
		a.clockJob.Close()
		a.clockJob = nil
	}
	a.stop("")
}

func (a *app) sessionAction(ctx context.Context, s *subs.Subscription, c command) (bool, string, error) {
	if c.Action == "stop" {
		pending := a.clockRun != "" || a.vpn != nil && a.vpn.link == nil
		ownedMarker := a.vpn != nil && a.vpn.network != nil && a.vpn.network.AutoStart
		a.clockRun = ""
		if pending {
			a.stop("Восстановление отменено. VPN выключен.")
		} else {
			a.stop("")
		}
		// Also cancel any leftover marker when invoked via --vpn-off
		// before a scheduled start or after a failed initialization.
		if !ownedMarker && a.trial != nil && a.trial.Profiles() && !a.trial.LocalOnly() {
			_ = a.disarmBoot() // bootStopPending survives failed directory sync
		}
		if a.cleanupPending {
			return false, "", keenetic.ErrCleanup
		}
		if a.bootStopPending {
			return false, "", errBootStop
		}
		return false, "", nil
	}
	if c.Action != "start" && c.Action != "recheck" {
		return false, "", errAction
	}
	recheck := c.Action == "recheck"
	if s == nil || s.Selected == "" || s.Selected != c.ID || !canProbe(s) || a.active() != recheck {
		return false, "", errAction
	}
	var profile subs.Profile
	for _, p := range s.Profiles {
		if p.ID == s.Selected {
			profile = p
			break
		}
	}
	if len(profile.Members) == 0 {
		return false, "", subs.ErrFormat
	}
	recent := a.recent(s, s.Selected)
	preferred := recent.BestNode
	delete(a.live, s.Selected)
	target := []subs.Profile{profile}
	nodes, e := a.verifiedNodes(ctx, s, target...)
	if e != nil {
		if recheck && ctx.Err() == nil {
			a.stop(e.Error())
		}
		return false, "", e
	}
	if nodes == nil {
		a.stop("Подписка не подтверждена. Подключение остановлено.")
		return true, "", nil
	}
	if recheck && s.Expires != a.conn.expires {
		a.stop("Срок подписки изменился. Повторите подключение.")
		return true, "", nil
	}
	var result probe.Result
	var session probe.Session
	if recheck {
		session = a.conn.core
		preferred = a.conn.best
		result = session.Check(ctx)
		result.Omitted = a.conn.omitted
	} else {
		// Bound the selected server preflight within the HTTP deadline.
		launchCtx, cancel := context.WithTimeout(ctx, 80*time.Second)
		defer cancel()
		if a.trial != nil && !s.NativeXray {
			return a.routerConnect(launchCtx, s, target, nodes, false, sample{})
		}
		if s.NativeXray {
			runner, err := a.nativeRunner(s)
			if err != nil {
				return false, "", err
			}
			session, result, preferred, e = runner.StartXray(launchCtx, target[0], nodes, s.ProviderRules, a.port, s.Expires)
		} else {
			options := make([]subs.Node, 0, len(profile.Members))
			for _, idx := range profile.Members {
				if idx < 0 || idx >= len(nodes) {
					return false, "", subs.ErrFormat
				}
				if nodes[idx].Name == target[0].Pinned {
					options = append(options, nodes[idx])
				}
			}
			if len(options) != 1 {
				return false, "", errMember
			}
			preferred = options[0].Name
			session, result, e = a.start(launchCtx, options[0], a.port, s.Expires)
		}
		if e != nil {
			if ctx.Err() != nil {
				return false, "", errors.New("Запуск отменён.")
			}
			a.recordFailure(s.Selected, result, e)
			return false, "", e
		}
	}
	if ctx.Err() != nil {
		if !recheck {
			session.Stop()
		}
		return false, "", errors.New("Действие отменено.")
	}
	if !session.Alive() || !result.Accessible() {
		if recheck {
			a.stop(probe.ErrAccess.Error())
		} else {
			session.Stop()
			a.conn = connection{message: probe.ErrAccess.Error()}
		}
		a.recordFailure(s.Selected, result, probe.ErrAccess)
		return s.Kind == "url", "", nil
	}
	if !recheck {
		a.conn = connection{core: session, omitted: result.Omitted, viaRelay: result.ViaRelay, since: time.Now().Unix(), expires: s.Expires, best: preferred}
		if s.NativeXray {
			a.conn.members = nativeMembers(target[0], nodes)
		}
	}
	a.confirm(s.Selected, result)
	return s.Kind == "url", "", nil
}

func (a *app) confirm(id string, v probe.Result) {
	if a.live == nil {
		a.live = map[string]sample{}
	}
	a.conn.checked = time.Now().Unix()
	a.live[id] = sample{Result: v, At: a.conn.checked, Passed: 1, Session: true, BestNode: a.conn.best}
}

func (a *app) recordFailure(id string, v probe.Result, err error) {
	if v.Problem == "" {
		switch {
		case errors.Is(err, probe.ErrProviderDNS):
			v.Problem = "providerDNS"
		case errors.Is(err, probe.ErrProviderResolver):
			v.Problem = "providerResolver"
		case errors.Is(err, probe.ErrAddress):
			v.Problem = probe.Resolve
		case errors.Is(err, probe.ErrProfile):
			v.Problem = probe.Invalid
		case errors.Is(err, probe.ErrAccess), errors.Is(err, errNoExit):
			v.Problem = probe.Failed
		default:
			return
		}
	}
	v.MS = 0
	if a.live == nil {
		a.live = map[string]sample{}
	}
	a.live[id] = sample{Result: v, At: time.Now().Unix()}
}

// A successful recent probe is only a hint. verifiedNodes must have checked the
// current provider first. Every attempt runs a fresh HTTPS preflight before use.
func (a *app) startGroup(ctx context.Context, nodes []subs.Node, hint string, expires int64) (probe.Session, probe.Result, string, error) {
	try := func(n subs.Node) (probe.Session, probe.Result, string, error) {
		c, r, err := a.start(ctx, n, a.port, expires)
		return c, r, n.Name, err
	}
	if len(nodes) == 1 {
		return try(nodes[0])
	}
	attempts := 0
	retryable := func(err error) bool { return errors.Is(err, probe.ErrAccess) || errors.Is(err, probe.ErrAddress) }
	if hint != "" {
		for i, node := range nodes {
			if node.Name != hint {
				continue
			}
			c, r, k, err := try(node)
			attempts++
			if !retryable(err) || ctx.Err() != nil {
				return c, r, k, err
			}
			nodes = append(nodes[:i:i], nodes[i+1:]...)
			break
		}
	}
	if len(nodes) == 1 {
		return try(nodes[0])
	}
	results, err := a.run(ctx, nodes)
	if err != nil || len(results) != len(nodes) {
		return nil, probe.Result{}, "", probe.ErrCore
	}
	var order []int
	for i, r := range results {
		if r.Problem == "" && r.MS > 0 {
			order = append(order, i)
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return results[order[i]].MS < results[order[j]].MS })
	for _, i := range order {
		if ctx.Err() != nil || attempts >= 3 {
			break
		}
		attempts++
		c, r, k, err := try(nodes[i])
		if !retryable(err) {
			return c, r, k, err
		}
	}
	if ctx.Err() != nil {
		return nil, probe.Result{}, "", errors.New("Время запуска истекло. Подключение остановлено.")
	}
	return nil, probe.Result{}, "", errNoExit
}
