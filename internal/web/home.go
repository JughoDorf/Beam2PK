package web

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"beam2pk/internal/router/keenetic"
)

const cookieName = "__Host-Beam2PK"
const sessionTime = 12 * time.Hour
const maxSessions = 12

type attempts struct {
	count int
	until time.Time
}
type homeGate struct {
	app        *app
	host       string
	prefix     netip.Prefix
	id         identity
	mu         sync.Mutex
	sessions   map[string]time.Time
	attempts   map[netip.Addr]attempts
	total      attempts
	passwordMu sync.Mutex
}

// HTTPS and SSH share state and action locks, never their access policies.
func (a *app) HomeHandler(home netip.Prefix, port uint16) (http.Handler, *tls.Config, error) {
	if a.trial == nil || !home.IsValid() || !home.Addr().Is4() || !home.Addr().IsPrivate() || port < 1024 {
		return nil, nil, errIdentityFile
	}
	id, pair, err := readIdentity(a.dir, home.Addr())
	if err != nil {
		return nil, nil, err
	}
	g := &homeGate{app: a, host: netip.AddrPortFrom(home.Addr(), port).String(), prefix: home, id: id, sessions: map[string]time.Time{}, attempts: map[netip.Addr]attempts{}}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	return g, tlsCfg, nil
}

func (g *homeGate) session(r *http.Request) string {
	c, e := r.Cookie(cookieName)
	if e != nil || len(c.Value) > 64 {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if exp, ok := g.sessions[c.Value]; ok && time.Now().Before(exp) {
		return c.Value
	}
	delete(g.sessions, c.Value)
	return ""
}

func sendCookie(w http.ResponseWriter, token string) {
	maxAge := int(sessionTime / time.Second)
	if token == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}
func (g *homeGate) issue(w http.ResponseWriter, old string, reset bool) {
	now := time.Now()
	token := rand.Text()
	g.mu.Lock()
	defer g.mu.Unlock()
	if reset {
		clear(g.sessions)
	}
	delete(g.sessions, old)
	oldest, first := "", now.Add(2*sessionTime)
	for k, exp := range g.sessions {
		if !exp.After(now) {
			delete(g.sessions, k)
			continue
		}
		if exp.Before(first) {
			oldest, first = k, exp
		}
	}
	if len(g.sessions) >= maxSessions {
		delete(g.sessions, oldest)
	}
	g.sessions[token] = now.Add(sessionTime)
	sendCookie(w, token)
	w.WriteHeader(http.StatusNoContent)
}

// Serialize password derivations and bound unsuccessful attempts. Expiration
// is lazy: no goroutine and no writes to the USB drive for logins.
func (g *homeGate) password(w http.ResponseWriter, r *http.Request, peer netip.Addr, old string, change bool) {
	var v struct{ Password, Next string }
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&v) != nil || dec.Decode(&struct{}{}) != io.EOF || v.Password == "" || len(v.Password) > 512 {
		send(w, 400, obj{"error": "Введите пароль панели."})
		return
	}
	if !g.passwordMu.TryLock() {
		send(w, 429, obj{"error": "Вход занят. Повторите через несколько секунд."})
		return
	}
	defer g.passwordMu.Unlock()
	if change && (old == "" || g.session(r) != old) {
		send(w, 401, obj{"error": "Войдите заново."})
		return
	}
	now := time.Now()
	for k, a := range g.attempts {
		if !a.until.After(now) {
			delete(g.attempts, k)
		}
	}
	if !g.total.until.After(now) {
		g.total = attempts{until: now.Add(time.Minute)}
	}
	a := g.attempts[peer]
	if a.count >= 5 || g.total.count >= 20 {
		send(w, 429, obj{"error": "Слишком много попыток. Повторите через минуту."})
		return
	}
	if !g.id.verify(v.Password) {
		if a.count == 0 {
			a.until = now.Add(time.Minute)
		}
		a.count++
		g.total.count++
		g.attempts[peer] = a
		send(w, 401, obj{"error": "Неверный пароль Beam2PK."})
		return
	}
	delete(g.attempts, peer)
	if r.Context().Err() != nil {
		return
	}
	if change {
		if v.Next == v.Password {
			send(w, 400, obj{"error": "Введите другой пароль."})
			return
		}
		next := g.id
		if e := next.setPassword(v.Next); e != nil {
			send(w, 400, obj{"error": e.Error()})
			return
		}
		if !g.app.beginSettingsWrite() {
			send(w, 409, obj{"error": "Панель занята. Повторите смену пароля после завершения операции."})
			return
		}
		defer g.app.settingsMu.Unlock()
		if next.save(g.app.dir, false) != nil {
			send(w, 500, obj{"error": "Не удалось записать новый пароль. Старый пароль сохранён."})
			return
		}
		g.id = next
	}
	g.issue(w, old, change)
}

func (g *homeGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	panelHeaders(w)
	remote, e := netip.ParseAddrPort(r.RemoteAddr)
	origin := r.Header.Get("Origin")
	expected := "https://" + g.host
	if e != nil || !keenetic.HomeClient(g.prefix, remote.Addr()) || r.TLS == nil || r.Host != g.host || r.URL.IsAbs() || r.URL.RawQuery != "" || len(r.Header.Values("Origin")) > 1 || origin != "" && origin != expected {
		http.Error(w, "Forbidden", 403)
		return
	}
	if r.Method == http.MethodPost {
		if origin != expected || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Beam2PK") != "1" {
			http.Error(w, "Forbidden", 403)
			return
		}
	} else if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", 405)
		return
	}
	token := g.session(r)
	path := r.URL.Path
	if r.Method == http.MethodPost && path == "/api/login" {
		g.password(w, r, remote.Addr(), token, false)
		return
	}
	if r.Method == http.MethodGet && (path == "/app.css" || path == "/mark.svg" || path == "/login.js") {
		serveAsset(w, r)
		return
	}
	if token == "" {
		if r.Method == http.MethodGet && (path == "/" || path == "/index.html" || path == "/password") {
			if path == "/password" {
				http.Redirect(w, r, "/#change-password", http.StatusSeeOther)
				return
			}
			r.URL.Path = "/login.html"
			serveAsset(w, r)
			return
		}
		send(w, 401, obj{"error": "Войдите в Beam2PK."})
		return
	}
	if r.Method == http.MethodPost {
		switch path {
		case "/api/route-check":
			g.app.serveRouteCheck(w, r)
			return
		case "/api/diagnostics/udp":
			g.app.serveUDP(w, r)
			return
		case "/api/logout":
			g.mu.Lock()
			delete(g.sessions, token)
			g.mu.Unlock()
			sendCookie(w, "")
			w.WriteHeader(204)
			return
		case "/api/password":
			g.password(w, r, remote.Addr(), token, true)
			return
		}
	}
	if r.Method == http.MethodGet && path == "/password" {
		r.URL.Path = "/login.html"
		serveAsset(w, r)
		return
	}
	if path == "/api/share" || path == "/api/share/routes" {
		g.app.serveShare(w, r)
		return
	}
	g.app.panel(w, r)
}
