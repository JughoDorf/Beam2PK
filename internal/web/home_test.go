package web

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/router/keenetic"
)

func TestHomeLogin(t *testing.T) {
	a, e := NewWithPort(t.TempDir(), DefaultProxyPort)
	if e != nil {
		t.Fatal(e)
	}
	a.trial = keenetic.Local()
	p := netip.MustParsePrefix("192.168.22.1/24")
	addr := p.Addr()
	const host = "192.168.22.1:8443"
	const origin = "https://" + host
	pass, next := rand.Text()[:6], rand.Text()[:6]
	if _, _, e := a.HomeHandler(p, 8088); e == nil {
		t.Fatal("uninitialized")
	}
	if _, e := InitHome(a.dir, addr, strings.NewReader("short")); e == nil {
		t.Fatal("weak password")
	}
	if _, e := InitHome(a.dir, addr, strings.NewReader(pass)); e != nil {
		t.Fatal(e)
	}
	if _, e := InitHome(a.dir, addr, strings.NewReader(next)); e == nil {
		t.Fatal("overwritten")
	}
	h, cfg, e := a.HomeHandler(p, 8443)
	if e != nil || cfg.MinVersion < tls.VersionTLS12 {
		t.Fatal(e)
	}
	leaf := cfg.Certificates[0].Leaf
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	if _, e := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: addr.String()}); e != nil {
		t.Fatal(e)
	}
	if _, _, e := a.HomeHandler(netip.MustParsePrefix("192.168.22.2/24"), 8088); e == nil {
		t.Fatal("wrong IP")
	}
	call := func(path, payload string, cookie *http.Cookie, modify func(*http.Request), status int) *httptest.ResponseRecorder {
		t.Helper()
		method := "GET"
		if payload != "" {
			method = "POST"
		}
		req := httptest.NewRequest(method, origin+path, strings.NewReader(payload))
		req.URL.Scheme = ""
		req.URL.Host = ""
		req.RemoteAddr = "192.168.22.20:3818"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if method == "POST" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Beam2PK", "1")
			req.Header.Set("Origin", origin)
		}
		if modify != nil {
			modify(req)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s expected %d got %d", path, status, rec.Code)
		}
		if strings.Contains(rec.Body.String(), pass) || strings.Contains(rec.Body.String(), next) {
			t.Fatal("exposed password")
		}
		return rec
	}
	login := func(pass, newPass string) string {
		b, _ := json.Marshal(map[string]string{"password": pass, "next": newPass})
		return string(b)
	}
	if !strings.Contains(call("/", "", nil, nil, 200).Body.String(), "sessionForm") {
		t.Fatal("login page")
	}
	for _, path := range []string{"/api/state", "/api/diagnostics", "/app.js"} {
		call(path, "", nil, nil, 401)
	}
	for _, path := range []string{"/api/action", "/api/password", "/api/trial-stop", "/api/logout"} {
		call(path, "{}", nil, nil, 401)
	}
	for _, alter := range []func(*http.Request){
		func(r *http.Request) {
			r.RemoteAddr = "192.168.9.9:80"
			r.Header.Set("X-Forwarded-For", "192.168.22.20")
		},
		func(r *http.Request) { r.Host = "foreign.invalid:8088" },
		func(r *http.Request) { r.Host = "192.168.22.1:8088" },
		func(r *http.Request) { r.Header.Set("Origin", "https://192.168.22.1:8088") },
		func(r *http.Request) { r.TLS = nil },
		func(r *http.Request) { r.Header.Del("X-Beam2PK") },
		func(r *http.Request) { r.Header.Del("Origin") },
		func(r *http.Request) { r.Header.Set("Origin", "https://foreign.invalid") },
	} {
		call("/api/login", login(pass, ""), nil, alter, 403)
	}
	call("/api/login", login("incorrect", ""), nil, nil, 401)
	first := call("/api/login", login(pass, ""), nil, nil, 204).Result().Cookies()[0]
	if !first.HttpOnly || !first.Secure || first.SameSite != http.SameSiteStrictMode || first.Domain != "" || first.Path != "/" || first.MaxAge != 43200 {
		t.Fatal("cookie flags")
	}
	second := call("/api/login", login(pass, ""), nil, nil, 204).Result().Cookies()[0]
	call("/api/state", "", first, nil, 200)
	call("/api/diagnostics", "", second, nil, 200)
	call("/api/action", "{}", first, func(r *http.Request) { r.Header.Del("Origin") }, 403)
	if r := call("/password", "", nil, nil, 303); r.Header().Get("Location") != "/#change-password" {
		t.Fatal("lost destination")
	}
	call("/password", "", first, nil, 200)
	call("/api/password", login(pass, "short"), first, nil, 400)
	call("/api/password", login(pass, pass), first, nil, 400)
	call("/api/password", login("incorrect", next), first, nil, 401)
	changed := call("/api/password", login(pass, next), first, nil, 204).Result().Cookies()[0]
	call("/api/state", "", first, nil, 401)
	call("/api/state", "", second, nil, 401)
	call("/api/state", "", changed, nil, 200)
	call("/api/logout", "{}", changed, nil, 204)
	call("/api/state", "", changed, nil, 401)
	data, e := os.ReadFile(filepath.Join(a.dir, homeFile))
	if e != nil || strings.Contains(string(data), pass) || strings.Contains(string(data), next) {
		t.Fatal("saved password")
	}
	h, cfg, e = a.HomeHandler(p, 8443)
	if e != nil || !cfg.Certificates[0].Leaf.Equal(leaf) {
		t.Fatal("certificate changed")
	}
	call("/api/login", login(pass, ""), nil, nil, 401)
	renewed := call("/api/login", login(next, ""), nil, nil, 204).Result().Cookies()[0]
	g := h.(*homeGate)
	g.sessions[renewed.Value] = time.Now().Add(-time.Minute)
	call("/api/state", "", renewed, nil, 401)
	g.attempts[netip.MustParseAddr("192.168.22.20")] = attempts{5, time.Now().Add(time.Minute)}
	call("/api/login", login(next, ""), nil, nil, 429)
}
