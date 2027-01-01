package web

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

type routeTestSession struct {
	*fakeGateway
	work func(context.Context, string)
}

func (s *routeTestSession) CheckRoutes(ctx context.Context, domain, service string) ([]probe.RouteExplanation, []probe.ChatCheck, string) {
	if s.work != nil {
		s.work(ctx, domain)
	}
	return []probe.RouteExplanation{{Host: domain, Route: "unknown", Reason: "нет IP"}}, nil, "DNS"
}

func diagnosticFixture(t *testing.T) (*app, *routeTestSession) {
	a := autoFixture(t)
	sub := a.lib.Current()
	s := &routeTestSession{fakeGateway: &fakeGateway{done: make(chan struct{}), valid: true, path: "PROXY"}}
	now := time.Now().Unix()
	a.vpn = &homeVPN{runID: "active", subscription: sub.ID, profile: sub.Selected, memberAtLaunch: sub.Member,
		jobs: &fakeJobs{}, network: &networkOptions{Mode: "tproxy", Scope: "client"}, link: &fakeForward{},
		last: now, udp: udpWindow{capture: "current"}}
	a.conn = connection{core: s, checked: now, expires: sub.Expires}
	return a, s
}

func TestRouteCheckScope(t *testing.T) {
	a, s := diagnosticFixture(t)
	node := subs.Node{Type: "vless", Name: "fixed", Host: "93.184.216.34", Port: 443, TLS: true, UUID: "11111111-2222-4333-8444-555555555555"}
	if _, err := a.vpn.endpointDNS.Pin(t.Context(), node); err != nil {
		t.Fatal(err)
	}
	a.vpn.endpointDNS.Confirmed()
	calls := 0
	s.work = func(ctx context.Context, domain string) {
		calls++
		if !a.mu.TryLock() {
			t.Fatal("diagnosis holds watchdog lock")
		}
		a.mu.Unlock()
	}
	post := func(body string, code int) string {
		t.Helper()
		w := httptest.NewRecorder()
		a.serveRouteCheck(w, httptest.NewRequest("POST", "/api/route-check", strings.NewReader(body)))
		if w.Code != code {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	const prefix = `{"runID":"active","capture":"current",`
	for _, bad := range []string{`"domain":"127.0.0.1"`, `"domain":"https://example.org"`, `"service":"other"`, `"service":"chatgpt","domain":"example.org"`, `"domain":"a.com","extra":0`, `"domain":"a.com"}{}`} {
		post(prefix+bad+"}", 400)
	}
	post(`{"runID":"old","capture":"current","service":"chatgpt"}`, 409)
	post(`{"runID":"active","capture":"old","service":"chatgpt"}`, 409)
	if calls != 0 {
		t.Fatal("untrusted request reached core")
	}
	body := post(prefix+`"domain":"EXAMPLE.org."}`, 200)
	if strings.Contains(body, node.Host) || strings.Contains(body, "Сверка DNS") {
		t.Fatal("manual domain reached endpoint check")
	}
	for _, field := range []string{`"host":"example.org"`, `"mode":"tproxy"`, `"at":`, `"observed":"unknown"`} {
		if !strings.Contains(body, field) {
			t.Fatal("invalid diagnostic scope", field)
		}
	}
	post(prefix+`"service":"chatgpt"}`, 200)
	post(prefix+`"service":"chatgpt"}`, 429)
	post(prefix+`"service":"youtube"}`, 429)
	post(prefix+`"service":"youtube","domain":"example.org"}`, 400)
	if calls != 2 || !s.Alive() || a.conn.checked == 0 {
		t.Fatal("rate or supervision failure")
	}
	// The unauthenticated loopback dispatch must not trigger the diagnostic.
	req := httptest.NewRequest("POST", "http://127.0.0.1/api/route-check", strings.NewReader(prefix+`"domain":"example.org"}`))
	req.Header.Set("X-Beam2PK", "1")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.panel(w, req)
	if w.Code != 403 || calls != 2 {
		t.Fatal("missing gate", w.Code)
	}
	a.serviceNext = time.Time{}
	body = post(prefix+`"service":"youtube"}`, 200)
	if strings.Contains(body, node.Host) || !strings.Contains(body, "Сверка DNS не нужна") {
		t.Fatal("missing or unsafe endpoint summary")
	}
	if !strings.Contains(body, `"service":"youtube"`) || !strings.Contains(body, `"observed":"unknown"`) || calls != 3 || !s.Alive() {
		t.Fatal("video probe must not certify or stop a session", body)
	}
}

func TestRouteCheckCancelCapture(t *testing.T) {
	a, s := diagnosticFixture(t)
	s.work = func(ctx context.Context, _ string) {
		a.mu.Lock()
		a.vpn.clearUDP()
		a.vpn.udp.capture = "new"
		a.mu.Unlock()
		if ctx.Err() == nil {
			t.Fatal("probe survived capture removal")
		}
	}
	code, body := a.checkRoutes(t.Context(), routeQuery{RunID: "active", Capture: "current", Service: "chatgpt"})
	if code != 409 || body["routes"] != nil || !s.Alive() {
		t.Fatal("stale results", code)
	}
}
