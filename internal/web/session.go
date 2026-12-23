package web

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

const DefaultProxyPort = 17890

type startFunc func(context.Context, subs.Node, int, int64) (probe.Session, probe.Result, error)

type connection struct {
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

func (a *app) stop(message string) {
	if a.vpn != nil {
		v := a.vpn
		a.vpn = nil
		// SIGTERM during a router reboot must leave the last successful
		// activation intact. An explicit stop or terminal failure disarms it.
		if !a.closing && v.network != nil && v.network.AutoStart && a.disarmBoot() != nil {
			message = "VPN выключен. Не удалось удалить отметку автозапуска. Проверьте накопитель."
		}
		if v.link != nil && v.link.Close() != nil {
			a.record(message)
			message = keenetic.ErrCleanup.Error()
		}
		v.jobs.Close()
		a.live = nil
		if message == "" {
			message = "VPN выключен. Новые соединения идут напрямую."
		}
		a.saveHomeEvent(message)
	}
	if a.conn.core != nil {
		a.conn.core.Stop()
	}
	a.conn = connection{message: message}
}
func (a *app) active() bool {
	if a.vpn != nil && !a.vpn.jobs.Alive() {
		a.stop("Планировщик защиты остановлен. VPN отключён.")
	}
	if a.conn.core == nil {
		return false
	}
	if a.vpn != nil && a.vpn.link == nil {
		a.stop("Защита остановлена. VPN отключён.")
	} else if a.vpn != nil && !a.vpn.link.Valid() {
		a.suspend(a.vpn, keenetic.ErrExpired.Error())
	} else if a.conn.expires > 0 && time.Now().Unix() >= a.conn.expires {
		a.stop("Срок подписки истёк. Прокси остановлен.")
	} else if !a.conn.core.Alive() {
		if a.vpn != nil {
			a.coreFailure(a.vpn)
			return false
		}
		delete(a.live, a.lib.Current().Selected)
		a.stop("Процесс ядра завершился. Проверьте профиль и запустите прокси заново.")
	}
	return a.conn.core != nil
}
func (a *app) connectionState() obj {
	running := a.active()
	confirmed := running && a.conn.checked > 0 && time.Now().Unix()-a.conn.checked < lifetime
	status := obj{"running": running, "home": running && a.vpn != nil, "confirmed": confirmed, "checked": a.conn.checked, "automatic": a.conn.automatic, "address": net.JoinHostPort("127.0.0.1", strconv.Itoa(a.port)),
		"viaRelay": a.conn.viaRelay, "omitted": a.conn.omitted, "since": a.conn.since, "message": a.conn.message}
	if a.vpn != nil && a.vpn.link == nil {
		status["booting"] = a.vpn.booting
		status["route"] = "DIRECT"
		status["retryAt"] = a.vpn.retryAt.Unix()
		status["attempt"] = a.vpn.failures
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
		status["guardChecked"] = a.vpn.last
		status["guardSeconds"] = 15
		status["route"] = "PROXY"
	}
	return status
}

func (a *app) interruptRetry() {
	a.trialMu.Lock()
	defer a.trialMu.Unlock()
	if a.cancelRetry != nil {
		a.cancelRetry()
	}
}

// Shutdown does not affect any other VPN application.
func (a *app) Shutdown() {
	a.interruptRetry()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closing = true
	a.stop("")
}

func (a *app) sessionAction(ctx context.Context, s *subs.Subscription, c command) (bool, string, error) {
	if c.Action == "stop" {
		a.stop("")
		// Also cancel any leftover marker when invoked via --vpn-off
		// before a scheduled start or after a failed initialization.
		if a.trial != nil && a.trial.Profiles() && !a.trial.LocalOnly() && a.disarmBoot() != nil {
			return false, "", errDisk
		}
		return false, "", nil
	}
	if c.Action == "autoStart" {
		if !canProbe(s) || a.active() || c.ID != "" {
			return false, "", errAction
		}
		return a.autoStart(ctx, s)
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
	if recheck && a.conn.automatic {
		target = append([]subs.Profile(nil), s.Profiles...)
	}
	nodes, e := a.verifiedNodes(ctx, s, target...)
	if e != nil {
		if recheck && ctx.Err() == nil {
			a.stop(e.Error())
		}
		return false, "", e
	}
	if nodes == nil {
		a.stop("Подписка не подтверждена. Прокси остановлен.")
		return true, "", nil
	}
	if recheck && s.Expires != a.conn.expires {
		a.stop("Срок подписки изменился. Запустите прокси заново.")
		return true, "", nil
	}
	options := make([]subs.Node, 0, len(profile.Members))
	for _, idx := range profile.Members {
		if idx < 0 || idx >= len(nodes) {
			return false, "", subs.ErrFormat
		}
		options = append(options, nodes[idx])
	}
	var result probe.Result
	var session probe.Session
	if recheck {
		session = a.conn.core
		preferred = a.conn.best
		result = session.Check(ctx)
		result.Omitted = a.conn.omitted
	} else {
		// Bound group selection, preflight and failover within the HTTP deadline.
		launchCtx, cancel := context.WithTimeout(ctx, 80*time.Second)
		defer cancel()
		if a.trial != nil && !s.NativeXray {
			return a.routerConnect(launchCtx, s, target, nodes, false, recent)
		}
		if s.NativeXray {
			runner, err := a.nativeRunner(s)
			if err != nil {
				return false, "", err
			}
			session, result, preferred, e = runner.StartXray(launchCtx, target[0], nodes, s.ProviderRules, a.port, s.Expires)
		} else {
			session, result, preferred, e = a.startWithRelay(launchCtx, options, relayNode(s, nodes), recent, s.Expires)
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
		automatic := recheck && a.conn.automatic
		session.Stop()
		a.conn = connection{message: probe.ErrAccess.Error()}
		a.recordFailure(s.Selected, result, probe.ErrAccess)
		if automatic {
			return a.chooseVerified(ctx, s, target, nodes)
		}
		return s.Kind == "url", "", nil
	}
	if !recheck {
		a.conn = connection{core: session, omitted: result.Omitted, viaRelay: result.ViaRelay, since: time.Now().Unix(), expires: s.Expires, best: preferred}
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
		return nil, probe.Result{}, "", errors.New("Время запуска истекло. Прокси остановлен.")
	}
	return nil, probe.Result{}, "", errNoExit
}
