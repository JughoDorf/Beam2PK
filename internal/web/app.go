package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

var Version = "0.20.5-dev"

type app struct {
	boot        *bootIdentity
	openNetwork networkLauncher
	share       shareController
	history     []event
	vpn         *homeVPN
	trial       *keenetic.Trial
	trialMu     sync.Mutex
	cancelTrial context.CancelFunc
	cancelRetry context.CancelFunc
	port        int
	conn        connection
	start       startFunc
	closing     bool
	started     time.Time
	draft       *draft
	mu          sync.Mutex
	dir         string
	lib         subs.Library
	live        map[string]sample
	run         measureFunc
	fetch       func(context.Context, subs.Source) (subs.Subscription, error)
}
type command struct {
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
}

func (a *app) state() obj {
	list := make([]obj, 0, len(a.lib.Items))
	for _, s := range a.lib.Items {
		list = append(list, obj{"id": s.ID, "title": s.Title, "kind": s.Kind, "status": s.Status(), "count": len(s.Profiles), "format": s.Format})
	}
	data := obj{"profileRouting": a.trial.Profiles(), "router": a.trial != nil, "localOnly": a.trial.LocalOnly(), "version": Version, "revision": a.lib.Revision, "library": list, "proxy": a.connectionState()}
	data["sharing"] = a.trial.Profiles() && !a.trial.LocalOnly()
	data["bootResume"] = a.boot != nil
	s := a.lib.Current()
	if s == nil {
		return data
	}
	profiles := make([]profileView, len(s.Profiles))
	for i, p := range s.Profiles {
		v := a.recent(s, p.ID)
		profiles[i] = profileView{
			ID: p.ID, Name: p.Name, Country: p.Country, Favorite: p.Favorite, Members: len(p.Members),
			Network: strings.ToUpper(p.Network), Security: p.Security, MS: v.MS, Ping: v.ApproxMS(),
			ViaRelay: v.ViaRelay, RelayEligible: eligible(p), Backup: v.Backup, HTTPStatus: v.HTTPStatus,
			Omitted: v.Omitted, Problem: v.Problem, OnlyDirect: v.OnlyDirect, DirectProblem: v.DirectProblem,
			Issues: v.Issues, Tested: v.At, Passed: v.Passed, Session: v.Session,
		}
	}
	var hasXray bool
	if a.trial.Profiles() {
		hasXray = probe.ProfileRunner(false).Installed()
	} else {
		hasXray = probe.Xray().Installed()
	}
	data["current"] = obj{"id": s.ID, "title": s.Title, "format": s.Format, "kind": s.Kind, "selected": s.Selected, "status": s.Status(), "connected": false, "profiles": profiles, "used": s.Used, "total": s.Total, "expires": s.Expires, "updated": s.Updated, "checked": s.Checked, "interval": s.Interval, "skipped": s.Skipped, "duplicates": s.Duplicates, "notice": s.Notice, "xrayJSON": s.Source.XrayJSON, "hasHWID": s.Source.HWID != "", "relay": s.RelayID, "splitRU": s.SplitRU, "nativeXray": s.NativeXray, "providerRules": s.ProviderRules, "hasXray": hasXray}
	data["now"] = time.Now().Unix()
	data["lifetime"] = lifetime
	data["probe"] = canProbe(s)
	if data["proxy"].(obj)["confirmed"] == true {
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
		if !a.mu.TryLock() {
			send(w, 409, obj{"error": "Идёт проверка. Обновите сводку после её завершения."})
			return
		}
		result := a.diagnostics()
		tun := a.vpn != nil && a.vpn.link != nil && (a.vpn.network != nil && a.vpn.network.Mode == "tun" || a.vpn.network == nil && a.vpn.tunClient.IsValid())
		router := a.trial != nil
		a.mu.Unlock()
		if router {
			addMetrics(r.Context(), result, tun)
		}
		send(w, 200, result)
		return
	}
	if r.Method == "GET" && r.URL.Path != "/api/state" {
		serveAsset(w, r)
		return
	}
	if r.Method == "GET" {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.expireDraft()
		send(w, 200, a.state())
		return
	}
	if a.trial != nil && r.Method == "POST" && r.URL.Path == "/api/trial-stop" && r.Header.Get("X-Beam2PK") == "1" && r.Header.Get("Content-Type") == "application/json" {
		a.trialMu.Lock()
		if a.cancelTrial != nil {
			a.cancelTrial()
		}
		a.trialMu.Unlock()
		send(w, 200, obj{"requested": true})
		return
	}
	if r.Method != "POST" || r.URL.Path != "/api/action" || r.Header.Get("X-Beam2PK") != "1" || r.Header.Get("Content-Type") != "application/json" {
		send(w, 403, obj{"error": "Недопустимый запрос"})
		return
	}
	var c command
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*subs.MaxBody+16384)).Decode(&c) != nil {
		send(w, 400, obj{"error": "Проверьте данные и размер импорта"})
		return
	}
	if c.Action == "stop" {
		a.interruptRetry()
		a.mu.Lock()
	} else if !a.mu.TryLock() {
		send(w, 409, obj{"error": "Операция уже выполняется"})
		return
	}
	defer a.mu.Unlock()
	if a.closing {
		send(w, 503, obj{"error": "Панель закрывается."})
		return
	}
	if c.Revision != a.lib.Revision && c.Action != "stop" {
		send(w, 409, obj{"error": "Состояние изменилось в другой вкладке. Обновите страницу."})
		return
	}
	a.expireDraft()
	if c.Action == "update" {
		a.updatePanel(w, r, c)
		return
	}
	if a.vpn != nil && c.Action == "recheck" {
		a.checkHome(r.Context(), a.vpn, true)
		send(w, 200, a.state())
		return
	}
	a.active()
	if a.vpn != nil && a.vpn.link == nil && c.Action != "stop" {
		send(w, 409, obj{"error": "Отмените переподключение перед изменением профиля."})
		return
	}
	if c.Action == "trial" {
		if a.vpn != nil {
			send(w, 409, obj{"error": "VPN уже включён. Для теста сначала выключите его."})
			return
		}
		a.homeTrial(w, r, c)
		return
	}
	if a.trial != nil && (c.Action == "engine" || c.Action == "routing" || c.Action == "relay") {
		send(w, 400, obj{"error": "Маршрутизация на роутере задаётся режимом запуска и профилем подписки."})
		return
	}
	if a.active() && c.Action != "homeStart" && c.Action != "stop" && c.Action != "recheck" && c.Action != "favorite" && c.Action != "discard" && !(c.Action == "delete" && c.ID != a.lib.Active) {
		send(w, 409, obj{"error": "Сначала остановите локальный прокси."})
		return
	}
	switch c.Action {
	case "preview":
		v, err := a.preview(r.Context(), c)
		if err != nil {
			send(w, 400, obj{"error": err.Error()})
			return
		}
		send(w, 200, v)
		return
	case "discard":
		if a.draft != nil && a.draft.item.ID == c.ID {
			a.draft = nil
		}
		send(w, 200, obj{"discarded": true})
		return
	}
	l := a.lib
	l.Items = slices.Clone(l.Items)
	if s := l.Current(); s != nil {
		s.Profiles = slices.Clone(s.Profiles)
	}
	var change bool
	var drop string
	var e error
	if !a.active() && c.Action != "favorite" && c.Action != "discard" {
		a.conn.message = ""
	}
	if c.Action == "networkStart" {
		change, drop, e = a.networkStart(r, l.Current(), c)
	} else if c.Action == "tunStart" {
		change, drop, e = a.startClientTUN(r, l.Current(), c)
	} else if c.Action == "homeStart" {
		change, drop, e = a.startHome(r.Context(), l.Current(), c, nil)
	} else if c.Action == "autoStart" || c.Action == "start" || c.Action == "stop" || c.Action == "recheck" {
		change, drop, e = a.sessionAction(r.Context(), l.Current(), c)
	} else if c.Action == "probeDirect" {
		change, drop, e = a.measureRoutes(r.Context(), l.Current(), c.ID, false)
	} else if c.Action == "probe" {
		change, drop, e = a.measure(r.Context(), l.Current(), c.ID)
	} else {
		change, drop, e = a.apply(r.Context(), &l, c)
	}
	if e != nil {
		send(w, 400, obj{"error": e.Error(), "state": a.state()})
		return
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
			a.stop("Ошибка записи. Прокси остановлен.")
			a.live = nil
			if s := l.Current(); s != nil && (c.Action == "import" || c.Action == "commit" || (c.Action == "check" || c.Action == "autoStart") && drop != "" && s.Provider != drop) {
				subs.RemoveProvider(a.dir, s.Provider)
			}
			send(w, 500, obj{"error": errDisk.Error()})
			return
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
	send(w, 200, info)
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
					if len(l.Items) > 0 {
						l.Active = l.Items[0].ID
					}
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
					s.Selected = p.ID
				} else {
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
		v, e := a.fetch(ctx, source)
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
			failure(s, e)
			return true, "", nil
		}
		if s.NativeXray && v.Format != "Xray JSON" {
			return false, "", errors.New("Чтобы сменить формат, сначала выберите Mihomo.")
		}
		retainChoices(s, &v, now)
		if a.trial != nil {
			a.policy(&v)
			// Reuse a verified generation only when the ordered endpoints are
			// identical. New profile metadata still takes effect atomically.
			if saved, err := s.ProviderNodes(a.dir); err == nil && sameNodes(saved, v.Nodes) {
				v.Provider = s.Provider
				v.Nodes = nil
				for i := range v.Profiles {
					v.Profiles[i].XrayJSON = nil
				}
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
	case "probe", "probeDirect", "autoStart", "start", "recheck", "homeStart", "tunStart", "networkStart":
	default:
		return false
	}
	return old != nil && next != nil && old.ID == next.ID && old.Provider == next.Provider && old.Selected == next.Selected &&
		old.Revoked == next.Revoked && old.Expires == next.Expires && old.Access == next.Access &&
		old.Notice == next.Notice && old.Total == next.Total
}

// Keep preferences by human-readable identity across an authenticated refresh.
// Never transfer a node's previous success to a rotated connection.
func retainChoices(s, v *subs.Subscription, now int64) {
	v.ID = s.ID
	v.Title = s.Title
	v.NativeXray = s.NativeXray
	v.ProviderRules = s.ProviderRules && v.Format == "Xray JSON"
	v.SplitRU = s.SplitRU
	v.Checked = now
	v.Updated = now
	old := make(map[string]subs.Profile, len(s.Profiles))
	for _, p := range s.Profiles {
		old[p.Name] = p
	}
	for i, q := range v.Profiles {
		if p, ok := old[q.Name]; ok && p.Country == q.Country {
			if v.Selected == q.ID {
				v.Selected = p.ID
			}
			v.Profiles[i].ID = p.ID
			v.Profiles[i].Favorite = p.Favorite
			if p.ID == s.RelayID && eligible(q) {
				v.RelayID = p.ID
			}
			if p.ID == s.Selected {
				v.Selected = p.ID
			}
		}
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
