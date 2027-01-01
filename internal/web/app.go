package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"beam2pk/internal/update"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

var Version = "0.21.0"

type app struct {
	ndm             ndmStats
	checkOnly       bool // under mu, confines diagnostic launches to loopback
	boot            *bootIdentity
	clockJob        checks // only while waiting for the LAN certificate's validity window
	clockRun        string // independently cancellable while SSH is the only access
	openNetwork     networkLauncher
	bindRetry       func(context.Context, *homeVPN) error // nil uses the current router's device binding
	share           shareController
	history         []event
	lastFault       *fault
	lastConfirmedAt int64 // last admitted VPN check in this process, never proof of current access
	vpn             *homeVPN
	trial           *keenetic.Trial
	trialMu         sync.Mutex
	deviceMu        sync.Mutex
	settingsMu      sync.Mutex // password and sharing writes must not overlap a backup
	metricsMu       sync.Mutex
	udpMu           sync.Mutex
	udpNext         time.Time // guarded by mu, shared across sessions
	serviceNext     time.Time // shared budget for manual HTTPS/WebSocket diagnostics
	usage           keenetic.Usage
	cancelTrial     context.CancelFunc
	cancelRetry     context.CancelFunc
	retryRun        string // protected by trialMu, alongside cancelRetry
	retryWAN        bool   // same lock, only while verifying the direct path
	retryActive     bool   // same lock, gates already admitted during this retry
	cleanupPending  bool   // a failed rollback must not be reported as DIRECT
	bootStopPending bool   // removal of the persistent permission is not durable yet
	port            int
	conn            connection
	start           startFunc
	closing         bool
	updating        bool
	started         time.Time
	draft           *draft
	mu              sync.Mutex
	dir             string
	lib             subs.Library
	live            map[string]sample
	run             measureFunc
	fetch           func(context.Context, subs.Source) (subs.Subscription, error)
}
type command struct {
	Member                            int
	CancelPending                     bool   `json:"cancelPending,omitempty"`
	RunID                             string `json:"runID,omitempty"`
	Options                           *networkOptions
	Reconnect                         bool
	Device                            bool
	Action, ID, Revision, Title, Text string
	Source                            subs.Source
}
type obj map[string]any

func New(dir string) (http.Handler, error) {
	return NewWithPort(dir, DefaultProxyPort)
}
func NewWithPort(dir string, port int) (*app, error) {
	if port < 1024 || port > 65535 {
		return nil, errors.New("invalid proxy port")
	}
	l, e := subs.Open(dir)
	if e != nil {
		return nil, e
	}
	a := &app{dir: dir, lib: l, fetch: subs.Fetch, run: probe.Local().Measure, started: time.Now(), port: port}
	a.start = func(ctx context.Context, n subs.Node, port int, expires int64) (probe.Session, probe.Result, error) {
		core := probe.Local()
		if sub := a.lib.Current(); sub != nil {
			core.SplitRU = sub.SplitRU
		}
		return core.Start(ctx, n, port, expires)
	}
	return a, nil
}

// Serialize only the fields displayed by the panel. Keep raw profiles, nodes
// and per-probe candidates out of the response.
type profileView struct {
	Aliases       []int          `json:"aliases,omitempty"`
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Country       string         `json:"country"`
	Favorite      bool           `json:"favorite"`
	Members       int            `json:"members"`
	Network       string         `json:"network"`
	Security      string         `json:"security"`
	MS            int            `json:"ms"`
	Ping          int            `json:"ping"`
	ViaRelay      bool           `json:"viaRelay"`
	RelayEligible bool           `json:"relayEligible"`
	Backup        bool           `json:"backup"`
	HTTPStatus    int            `json:"httpStatus"`
	Omitted       int            `json:"omitted"`
	Problem       string         `json:"problem"`
	OnlyDirect    bool           `json:"onlyDirect"`
	DirectProblem string         `json:"directProblem"`
	Issues        map[string]int `json:"issues"`
	Tested        int64          `json:"tested"`
	Passed        int            `json:"passed"`
	Session       bool           `json:"session"`
	Partial       bool           `json:"partial,omitempty"`
}

// Published options and per-probe error maps are immutable snapshots. Keep
// them that way: the HTTP encoder runs after the watchdog lock is released.
func (a *app) state() obj {
	return a.stateWithConnection(a.connectionState())
}

func (a *app) stateWithConnection(connection obj) obj {
	list := make([]obj, 0, len(a.lib.Items))
	for _, s := range a.lib.Items {
		list = append(list, obj{"id": s.ID, "title": s.Title, "kind": s.Kind, "status": s.Status(), "count": len(s.Profiles), "format": s.Format})
	}
	data := obj{"profileRouting": a.trial.Profiles(), "router": a.trial != nil, "localOnly": a.trial.LocalOnly(), "version": Version, "revision": a.lib.Revision, "library": list, "proxy": connection}
	data["sharing"] = a.trial.Profiles() && !a.trial.LocalOnly()
	data["bootResume"] = a.boot != nil
	if a.clockJob != nil {
		data["waitingForClock"] = true
		data["pendingBoot"] = a.clockRun != ""
		data["clockStopped"] = !a.clockJob.Alive()
	}
	s := a.lib.Current()
	if s == nil {
		return data
	}
	now := time.Now().Unix()
	recent := a.recentSamples(s, now)
	// Show an existing single-exit profile label when one is available.
	// Send only indices in this revision, never endpoints or credentials.
	var aliases map[int]int
	if hasGroups(*s) {
		aliases = make(map[int]int)
		for i, p := range s.Profiles {
			if len(p.Members) == 1 && aliases[p.Members[0]] == 0 {
				aliases[p.Members[0]] = i + 1
			}
		}
	}
	profiles := make([]profileView, len(s.Profiles))
	for i, p := range s.Profiles {
		v := recent[p.ID]
		profiles[i] = profileView{
			ID: p.ID, Name: p.Name, Country: p.Country, Favorite: p.Favorite, Members: len(p.Members),
			Network: strings.ToUpper(p.Network), Security: p.Security, MS: v.MS, Ping: v.ApproxMS(),
			ViaRelay: v.ViaRelay, RelayEligible: eligible(p), Backup: v.Backup, HTTPStatus: v.HTTPStatus,
			Omitted: v.Omitted, Problem: v.Problem, OnlyDirect: v.OnlyDirect, DirectProblem: v.DirectProblem,
			Issues: v.Issues, Tested: v.At, Passed: v.Passed, Session: v.Session, Partial: v.Partial,
		}
		if len(p.Members) > 1 && len(aliases) > 0 {
			var positions []int
			for j, idx := range p.Members {
				if alias := aliases[idx]; alias != 0 {
					if positions == nil {
						positions = make([]int, len(p.Members))
					}
					positions[j] = alias
				}
			}
			profiles[i].Aliases = positions
		}
	}
	var hasXray bool
	if a.trial.Profiles() {
		hasXray = s.NativeXray && probe.ProfileRunner(false).Installed()
		if !a.trial.LocalOnly() {
			route := a.networkSettings().effective()
			data["probeRouting"] = route.Mode
			if route.Mode == "services" || route.Mode == "smart" {
				data["probeCategories"] = route.Presets
				data["probeAddressCount"] = len(route.VPN)
			}
		}
	} else {
		hasXray = probe.Xray().Installed()
	}
	data["current"] = obj{"id": s.ID, "title": s.Title, "format": s.Format, "kind": s.Kind, "selected": s.Selected, "member": s.Member, "status": s.Status(), "connected": false, "profiles": profiles, "used": s.Used, "total": s.Total, "expires": s.Expires, "updated": s.Updated, "checked": s.Checked, "interval": s.Interval, "skipped": s.Skipped, "duplicates": s.Duplicates, "notice": s.Notice, "xrayJSON": s.Source.XrayJSON, "hasHWID": s.Source.HWID != "", "relay": s.RelayID, "splitRU": s.SplitRU, "nativeXray": s.NativeXray, "providerRules": s.ProviderRules, "hasXray": hasXray}
	data["current"].(obj)["usageKnown"] = s.UsageKnown
	if !s.NativeXray && a.trial.Profiles() {
		data["current"].(obj)["hasMihomo"] = probe.GatewayRunner().Installed()
	}
	data["now"] = now
	data["lifetime"] = lifetime
	data["probe"] = canProbe(s)
	if view := data["proxy"].(obj); view["confirmed"] == true && view["route"] == "PROXY" {
		data["current"].(obj)["connected"] = true
	}
	return data
}
func send(w http.ResponseWriter, code int, v obj) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func panelHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
}
func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	panelHeaders(w)
	host, _, _ := net.SplitHostPort(r.Host)
	if a.trial != nil {
		remote, _, _ := net.SplitHostPort(r.RemoteAddr)
		if !net.ParseIP(remote).IsLoopback() {
			http.Error(w, "Local only", 403)
			return
		}
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+r.Host {
		http.Error(w, "Local only", 403)
		return
	}
	a.panel(w, r)
}
func (a *app) panel(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && r.URL.Path == "/api/devices" {
		a.listDevices(w, r)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/api/diagnostics" {
		code, result := a.diagnosticSnapshot(r.Context())
		send(w, code, result)
		return
	}
	if r.Method == "GET" && r.URL.Path != "/api/state" {
		serveAsset(w, r)
		return
	}
	if r.Method == "GET" && r.Header.Get("X-Beam2PK-Status") == "live" {
		a.serveLiveStatus(w, r)
		return
	}
	if r.Method == "GET" {
		if !a.mu.TryLock() {
			// A provider request can own a.mu for the whole retry budget.
			// Only the new UI opts into a short, session-scoped response.
			// Do not inspect the library or provisional core outside a.mu.
			if r.Header.Get("X-Beam2PK-Status") == "brief" {
				a.trialMu.Lock()
				run, wan := a.retryRun, a.retryWAN
				if a.retryActive {
					run = ""
				}
				a.trialMu.Unlock()
				if run != "" {
					send(w, 200, obj{"version": Version, "proxy": obj{"restoring": true, "runID": run, "checkingWAN": wan}})
					return
				}
			}
			a.mu.Lock()
		}
		a.expireDraft()
		view := a.state()
		a.mu.Unlock()
		send(w, 200, view)
		return
	}
	if a.trial != nil && r.Method == "POST" && r.URL.Path == "/api/trial-stop" && r.Header.Get("X-Beam2PK") == "1" && r.Header.Get("Content-Type") == "application/json" {
		a.interruptTrial()
		send(w, 200, obj{"requested": true})
		return
	}
	if r.Method != "POST" || r.URL.Path != "/api/action" || r.Header.Get("X-Beam2PK") != "1" || r.Header.Get("Content-Type") != "application/json" {
		send(w, 403, obj{"error": "Недопустимый запрос"})
		return
	}
	var c command
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*subs.MaxBody+16384))
	// Stale clients must not silently downgrade an unsupported launch mode.
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		send(w, 400, obj{"error": "Проверьте данные и размер импорта"})
		return
	}
	code, reply := a.runCommand(w, r, c)
	if reply != nil {
		send(w, code, reply)
	}
}

// A slow LAN client must not hold up the next firewall lease renewal.
// Only the short trial (streaming) and installer write their own responses.
// Neither can run while a home gateway is active.
func (a *app) runCommand(w http.ResponseWriter, r *http.Request, c command) (int, obj) {
	var interrupted bool
	if c.Action == "stop" {
		// The loopback --vpn-off command is unconditional. A browser
		// stop or cancellation of a pending run cannot own a new trial.
		if r.TLS == nil && c.RunID == "" && !c.CancelPending {
			a.interruptTrial()
		}
		interrupted = a.interruptRetry(c.RunID, c.CancelPending)
		a.mu.Lock()
	} else if !a.mu.TryLock() {
		return 409, obj{"error": "Операция уже выполняется"}
	}
	defer a.mu.Unlock()
	if a.closing || a.updating && c.Action != "stop" {
		return 503, obj{"error": "Панель закрывается."}
	}
	if c.RunID != "" && c.RunID != a.currentRun() {
		// The retry can close its own gates and disarm the marker in
		// response to our cancellation before we acquire a.mu. Acknowledge
		// only that exact run, never an old tab or an uncertain cleanup.
		if interrupted && a.currentRun() == "idle" && !a.cleanupPending && !a.bootStopPending {
			return 200, a.state()
		}
		if c.Action == "stop" && c.CancelPending && a.currentRun() == "idle" {
			return 409, obj{"error": "Ожидание уже завершилось. Статус обновлён.", "state": a.state(), "stale": true}
		}
		return 409, obj{"error": "Подключение уже изменилось. Проверьте текущий статус.", "state": a.state(), "stale": true}
	}
	if c.Action == "stop" && c.CancelPending && a.clockRun == "" && (a.vpn == nil || a.vpn.link != nil) {
		return 409, obj{"error": "Ожидание уже завершилось. Статус обновлён.", "state": a.state(), "stale": true}
	}
	if c.Revision != a.lib.Revision && c.Action != "stop" {
		return 409, obj{"error": "Настройки изменились. Проверьте обновлённые данные.", "state": a.state(), "stale": true}
	}
	a.expireDraft()
	// Stop does not edit the subscription. Release the gates immediately,
	// without cloning the entire catalog or starting a health check.
	if c.Action == "stop" {
		if _, _, err := a.sessionAction(r.Context(), a.lib.Current(), c); err != nil {
			return 400, obj{"error": err.Error(), "state": a.state()}
		}
		return 200, a.state()
	}
	if a.trial != nil && !a.trial.LocalOnly() && update.MaintenanceActive() {
		return 409, obj{"error": "Идёт обслуживание панели. Дождитесь окончания обновления."}
	}
	if a.clockRun != "" {
		return 409, obj{"error": "Роутер ждёт синхронизации времени. Чтобы изменить настройки сейчас, отмените восстановление VPN."}
	}
	if a.clockJob != nil && c.Action != "checkDetached" {
		return 409, obj{"error": "Роутер ждёт синхронизации времени для HTTPS. VPN выключен. Проверьте часы и работу cron."}
	}
	if c.Action == "checkDetached" {
		if !a.cleanupPending || a.vpn != nil || a.conn.core != nil || a.trial == nil {
			return 409, obj{"error": "Обновите статус подключения.", "state": a.state()}
		}
		if err := a.trial.CheckDetached(); err != nil {
			return 409, obj{"error": "Остались временные правила или роутер не дал прочитать их. Ничего не удалено."}
		}
		const message = "Временные правила не обнаружены. Проверьте доступ в интернет перед запуском VPN."
		if a.disarmBoot() != nil || a.storeCaptureStatus("INACTIVE", message) != nil {
			return 500, obj{"error": errDisk.Error()}
		}
		a.cleanupPending = false
		a.conn.message = message
		a.record(message)
		return 200, a.state()
	}
	if a.cleanupPending {
		return 409, obj{"error": keenetic.ErrCleanup.Error(), "state": a.state()}
	}
	if a.bootStopPending {
		return 409, obj{"error": errBootStop.Error(), "state": a.state()}
	}
	if c.Action == "update" {
		a.updatePanel(w, r, c)
		return 0, nil
	}
	if a.vpn != nil && c.Action == "recheck" {
		ctx := r.Context()
		if a.vpn.link != nil {
			// A tab closing midway through a manual check is not a WAN
			// failure. Bound the check and optional repair independently.
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
		}
		a.checkHome(ctx, a.vpn, true)
		return 200, a.state()
	}
	// active may transition a running gateway into a saved WAN wait.
	// Authorize this command from one snapshot under the same lock. A
	// second refresh below the pending guard could bypass that guard.
	active := a.active()
	if a.cleanupPending {
		return 409, obj{"error": keenetic.ErrCleanup.Error(), "state": a.state()}
	}
	if a.vpn != nil && a.vpn.link == nil {
		return 409, obj{"error": "Отмените переподключение перед изменением профиля."}
	}
	if c.Action == "trial" {
		if a.trial == nil || a.trial.LocalOnly() || c.Options != nil {
			return 400, obj{"error": errAction.Error()}
		}
		if a.vpn != nil {
			return 409, obj{"error": "VPN уже включён. Для теста сначала выключите его."}
		}
		a.homeTrial(w, r, c)
		return 0, nil
	}
	if c.Action == "engine" || c.Action == "routing" || c.Action == "relay" {
		return 400, obj{"error": "Маршрутизация на роутере задаётся режимом запуска и профилем подписки."}
	}
	if active && c.Action != "recheck" && c.Action != "favorite" && c.Action != "discard" && !(c.Action == "delete" && c.ID != a.lib.Active) {
		return 409, obj{"error": "Сначала выключите VPN."}
	}
	switch c.Action {
	case "preview":
		v, err := a.preview(r.Context(), c)
		if err != nil {
			return 400, obj{"error": err.Error()}
		}
		return 200, v
	case "discard":
		if a.draft != nil && a.draft.item.ID == c.ID {
			a.draft = nil
		}
		return 200, obj{"discarded": true}
	}
	l := a.lib
	// Copy the subscription records for rollback. Existing profile slices
	// stay read-only until an action edits an individual profile.
	l.Items = slices.Clone(l.Items)
	var change bool
	var drop string
	var e error
	if !active && c.Action != "favorite" && c.Action != "discard" {
		a.conn.message = ""
	}
	if c.Action == "networkStart" {
		change, drop, e = a.networkStart(r, l.Current(), c)
	} else if c.Action == "tunStart" {
		change, drop, e = a.startClientTUN(r, l.Current(), c)
	} else if c.Action == "homeStart" {
		if s := l.Current(); s == nil || s.NativeXray || c.Options != nil {
			return 400, obj{"error": errAction.Error()}
		}
		change, drop, e = a.startHome(r.Context(), l.Current(), c, nil)
	} else if c.Action == "diagnose" {
		change, drop, e = a.localDiagnostic(r.Context(), l.Current(), c)
		if e != nil && !errors.Is(e, context.Canceled) && !errors.Is(e, errAction) {
			a.noteFailure(e)
		}
	} else if c.Action == "recheck" {
		change, drop, e = a.sessionAction(r.Context(), l.Current(), c)
	} else if c.Action == "probeDirect" {
		change, drop, e = a.measureRoutes(r.Context(), l.Current(), c.ID, false)
	} else if c.Action == "probe" {
		change, drop, e = a.measure(r.Context(), l.Current(), c.ID)
	} else {
		change, drop, e = a.apply(r.Context(), &l, c)
	}
	// Failed network preflight can carry a new denial or expiry. Commit only
	// that result, never a partially started gateway or a changed selection.
	if e != nil && c.Action == "networkStart" && a.conn.core == nil && a.vpn == nil {
		if !a.cleanupPending && !errors.Is(e, context.Canceled) {
			a.noteFailure(e)
			a.conn.message = recoveryHint(e)
		}
		if s := l.Current(); change && s != nil && s.Access == "unknown" {
			if !transientCheck(c.Action, a.lib.Current(), s) {
				l.Revision = subs.ID()
				if l.Save(a.dir) != nil {
					e = errDisk
				}
			}
			a.lib = l
		}
	}
	if e != nil {
		reply := obj{"error": e.Error(), "state": a.state()}
		if a.cleanupPending {
			reply["error"] = keenetic.ErrCleanup.Error()
			return 409, reply
		}
		var issue *probe.RouteIssue
		if c.Action == "networkStart" && errors.As(e, &issue) {
			reply["routeIssue"] = issue
		}
		return 400, reply
	}
	var warning string
	// Keep transient probes and usage counters in memory. Persist denials,
	// expiry changes and new selections immediately, even on USB.
	if change && a.trial != nil && transientCheck(c.Action, a.lib.Current(), l.Current()) {
		change = false
	}
	if change {
		l.Revision = subs.ID()
		if l.Save(a.dir) != nil {
			// A failed edit to the cloned catalog must not tear down the
			// existing gateway. Starts and access changes still fail open.
			if c.Action != "favorite" && !(c.Action == "delete" && c.ID != a.lib.Active) {
				a.stop("Ошибка записи. Подключение остановлено.")
				a.live = nil
			}
			if s := l.Current(); s != nil && (c.Action == "import" || c.Action == "commit" || c.Action == "check" && drop != "" && s.Provider != drop) {
				subs.RemoveProvider(a.dir, s.Provider)
			}
			if a.cleanupPending {
				return 500, obj{"error": keenetic.ErrCleanup.Error(), "state": a.state()}
			}
			a.noteFailure(errDisk)
			return 500, obj{"error": errDisk.Error(), "state": a.state()}
		}
		if c.Action == "delete" && probe.RemoveGeo(a.dir, c.ID) != nil {
			warning = "Подписка удалена. Осталась локальная копия геобаз."
		}
		if subs.RemoveProvider(a.dir, drop) != nil {
			warning = "Запись обновлена, но удалить старый файл профилей с диска не удалось."
		}
		a.draft = nil
	}
	if l.Active != a.lib.Active || c.Action == "check" || c.Action == "toggle" || c.Action == "relay" || c.Action == "engine" || c.Action == "routing" {
		a.live = nil
	}
	a.lib = l
	info := a.state()
	if warning != "" {
		info["warning"] = warning
	}
	return 200, info
}

func (a *app) fetchSubscription(ctx context.Context, source subs.Source) (subs.Subscription, error) {
	item, err := a.fetch(ctx, source)
	return item, subs.FetchError(err)
}

var errDisk = errors.New("Не удалось сохранить данные. Проверьте свободное место и права записи.")
var errAction = errors.New("Действие недоступно для этой подписки.")

func (a *app) apply(ctx context.Context, l *subs.Library, c command) (bool, string, error) {
	s := l.Current()
	now := time.Now().Unix()
	switch c.Action {
	case "import", "commit":
		var v subs.Subscription
		var e error
		if c.Action == "commit" {
			if a.draft == nil || a.draft.item.ID != c.ID {
				return false, "", errDraft
			}
			v = a.draft.item
			if v.Status() == "expired" {
				a.draft = nil
				return false, "", subs.ErrExpired
			}
		} else {
			v, e = a.prepare(ctx, c)
		}
		if e != nil {
			return false, "", e
		}
		if a.trial != nil {
			a.policy(&v)
		}
		if v.Stage(a.dir) != nil {
			return false, "", errDisk
		}
		l.Items = append(l.Items, v)
		l.Active = v.ID
		return true, "", nil
	case "activate":
		l.Active = c.ID
		if l.Current() == nil {
			return false, "", errAction
		}
		return true, "", nil
	case "delete":
		for i, item := range l.Items {
			if item.ID == c.ID {
				l.Items = slices.Delete(l.Items, i, i+1)
				if item.ID == l.Active {
					l.Active = ""
				}
				return true, item.Provider, nil
			}
		}
		return false, "", errAction
	}
	if s == nil {
		return false, "", errAction
	}
	if c.Action == "toggle" {
		s.Disabled = !s.Disabled
		return true, "", nil
	}
	if s.Disabled {
		return false, "", errAction
	}
	switch c.Action {
	case "engine":
		switch c.ID {
		case "mihomo":
			s.NativeXray = false
			s.ProviderRules = false
		case "xray":
			if s.Kind != "url" || s.Format != "Xray JSON" {
				return false, "", errAction
			}
			if !probe.Xray().Installed() {
				return false, "", probe.ErrXray
			}
			s.NativeXray = true
		default:
			return false, "", errAction
		}
		return true, "", nil
	case "routing":
		if s.NativeXray {
			if c.ID != "provider" && c.ID != "vpn" {
				return false, "", errAction
			}
			if c.ID == "provider" {
				if _, err := probe.XrayFor(a.dir, s.ID, true); err != nil {
					return false, "", err
				}
			}
			s.ProviderRules = c.ID == "provider"
			return true, "", nil
		}
		switch c.ID {
		case "vpn":
			s.SplitRU = false
		case "ru":
			if e := probe.Local().CheckRules(); e != nil {
				return false, "", e
			}
			s.SplitRU = true
		default:
			return false, "", errAction
		}
		return true, "", nil
	case "relay":
		if s.NativeXray {
			return false, "", errAction
		}
		if c.ID == "" {
			s.RelayID = ""
			return true, "", nil
		}
		for _, p := range s.Profiles {
			if p.ID == c.ID && eligible(p) {
				s.RelayID = p.ID
				return true, "", nil
			}
		}
		return false, "", errAction
	case "select", "favorite":
		for i, p := range s.Profiles {
			if p.ID == c.ID {
				if c.Action == "select" {
					if _, ok := memberIndex(p, c.Member); !ok {
						return false, "", errMember
					}
					s.Selected, s.Member = p.ID, c.Member
					delete(a.live, p.ID)
					if s.Notice == chooseAgain || s.Notice == formatChanged {
						s.Notice = ""
					}
				} else {
					s.Profiles = slices.Clone(s.Profiles)
					s.Profiles[i].Favorite = !p.Favorite
				}
				return true, "", nil
			}
		}
	case "check":
		if s.Kind != "url" {
			break
		}
		source := s.Source
		switch c.ID {
		case "json":
			source.XrayJSON = true
		case "original":
			source.XrayJSON = false
		case "":
		default:
			return false, "", errAction
		}
		v, e := a.fetchSubscription(ctx, source)
		if ctx.Err() != nil {
			return false, "", errors.New("Обновление отменено.")
		}
		if source.XrayJSON != s.Source.XrayJSON {
			if e != nil && !errors.Is(e, subs.ErrDenied) && !errors.Is(e, subs.ErrExpired) {
				return false, "", e
			}
			if e == nil && source.XrayJSON && (v.Format != "Xray JSON" || (len(v.Profiles) < len(s.Profiles) && !hasGroups(v))) {
				return false, "", errors.New("В Xray JSON меньше совместимых профилей. Сохранён прежний список.")
			}
		}
		if e != nil {
			a.noteFailure(e)
			failure(s, e)
			return true, "", nil
		}
		// Only an explicit return from /json may leave a native profile.
		restoreFormat := c.ID == "original" && s.Source.XrayJSON && a.trial.Profiles()
		if (s.NativeXray && v.Format != "Xray JSON" && !restoreFormat) || (!sameFormat(v.Format, s.Format) && source.XrayJSON == s.Source.XrayJSON) {
			return false, "", errors.New("Формат подписки изменился. Сохранён прежний список. Для другого формата добавьте подписку отдельно.")
		}
		saved, err := s.ProviderNodes(a.dir)
		if err != nil {
			// A temporary USB read failure cannot prove that the selected
			// endpoint disappeared. Do not replace the only known catalog.
			return false, "", errLocalCatalog
		}
		retainChoices(s, &v, saved, now)
		if a.trial != nil {
			a.policy(&v)
			if v.NativeXray != s.NativeXray {
				v.Selected, v.Member = "", 0
				v.Notice = formatChanged
			}
			if reuseNodes(saved, &v) {
				v.Provider = s.Provider
				*s = v
				return true, "", nil
			}
		}
		if v.Stage(a.dir) != nil {
			return false, "", errDisk
		}
		drop := s.Provider
		*s = v
		return true, drop, nil
	}
	return false, "", errAction
}

func transientCheck(action string, old, next *subs.Subscription) bool {
	switch action {
	case "probe", "probeDirect", "diagnose", "recheck", "homeStart", "tunStart", "networkStart":
	default:
		return false
	}
	return old != nil && next != nil && old.ID == next.ID && old.Provider == next.Provider && old.Selected == next.Selected && old.Member == next.Member &&
		old.Revoked == next.Revoked && old.Expires == next.Expires && old.Access == next.Access &&
		old.Notice == next.Notice && old.Total == next.Total
}

// Keep preferences by human-readable identity across an authenticated refresh.
// Never transfer a node's previous success to a rotated connection.
func retainChoices(s, v *subs.Subscription, nodes []subs.Node, now int64) {
	v.ID = s.ID
	v.Title = s.Title
	v.NativeXray = s.NativeXray
	v.ProviderRules = s.ProviderRules && v.Format == "Xray JSON"
	v.SplitRU = s.SplitRU
	v.Checked = now
	v.Updated = now
	v.Selected, v.RelayID, v.Member = "", "", 0
	pairs := pairProfiles(s.Profiles, nodes, v)
	for _, p := range s.Profiles {
		if q := pairs[p.Name]; q != nil {
			// A provider can reuse a label for another endpoint. Do not
			// transfer its ID, favorite or relay to the replacement.
			if p.ID == s.Selected {
				member, ok := matchMember(p, s.Member, nodes, *q, v.Nodes)
				if !ok {
					continue
				}
				v.Selected, v.Member = p.ID, member
			} else if len(p.Members) == 1 {
				if _, ok := matchMember(p, 0, nodes, *q, v.Nodes); !ok {
					continue
				}
			}
			q.ID = p.ID
			q.Favorite = p.Favorite
			if p.ID == s.RelayID && eligible(*q) {
				v.RelayID = p.ID
			}
		}
	}
	if v.Selected == "" && s.Selected != "" {
		v.Notice = chooseAgain
	} else if v.Selected == "" && (s.Notice == chooseAgain || s.Notice == formatChanged) {
		// Refreshing twice does not mean the user made a new choice.
		v.Notice = s.Notice
	}
}

func hasGroups(s subs.Subscription) bool {
	for _, p := range s.Profiles {
		if len(p.Members) > 1 {
			return true
		}
	}
	return false
}
