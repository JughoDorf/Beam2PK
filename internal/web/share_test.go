package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/router/keenetic"
)

const shareFixture = "[Interface]\nPrivateKey = test-only-marker\n"

type mockShareController struct {
	endpoint string
	issued   []byte
	calls    int
}

func (m *mockShareController) Status(vpn bool) keenetic.ShareStatus {
	m.calls++
	return keenetic.ShareStatus{Enabled: true, Ready: true, Active: m.endpoint != "", Endpoint: m.endpoint, ViaVPN: vpn}
}

func (m *mockShareController) Create(endpoint string) ([]byte, error) {
	m.calls++
	if m.endpoint != "" {
		return nil, keenetic.ErrTaken
	}
	m.endpoint = endpoint
	m.issued = []byte(shareFixture)
	return m.issued, nil
}

func (m *mockShareController) Revoke() error {
	m.calls++
	m.endpoint = ""
	return nil
}

func TestHomeShare(t *testing.T) {
	a, err := NewWithPort(t.TempDir(), DefaultProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	a.trial = &keenetic.Trial{}
	a.trial.UseProfiles()
	const host = "192.168.22.1:8443"
	const origin = "https://" + host
	const create = `{"action":"create","endpoint":"home.example.org"}`
	const revoke = `{"action":"revoke"}`
	const path = "/api/share"
	gate := &homeGate{app: a, host: host, prefix: netip.MustParsePrefix("192.168.22.1/24"), sessions: map[string]time.Time{}}
	login := httptest.NewRecorder()
	gate.issue(login, "", false)
	session := login.Result().Cookies()[0]

	// Exercise the HTTP handlers in memory. No sockets or router commands.
	call := func(h http.Handler, route, payload, from string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		method := http.MethodGet
		if payload != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, origin+route, strings.NewReader(payload))
		req.URL.Scheme, req.URL.Host = "", ""
		req.RemoteAddr = "192.168.22.20:3818"
		if h == a {
			req.Host = "127.0.0.1:8088"
			req.RemoteAddr = "127.0.0.1:4000"
			req.TLS = nil
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if from != "" {
			req.Header.Set("Origin", from)
		}
		if payload != "" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Beam2PK", "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, route, rec.Code, want)
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("%s %s: cacheable response", method, route)
		}
		if !(route == path && payload == create && want == 200) {
			if rec.Header().Get("Content-Disposition") != "" || strings.Contains(rec.Body.String(), "test-only-marker") || strings.Contains(rec.Body.String(), "PrivateKey") {
				t.Fatalf("%s %s: unexpected attachment or key", method, route)
			}
		}
		return rec
	}
	status := func() keenetic.ShareStatus {
		t.Helper()
		rec := call(gate, path, "", "", session, 200)
		var got keenetic.ShareStatus
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if status().Enabled {
		t.Fatal("unconfigured listener reported enabled")
	}
	const routes = path + "/routes"
	call(gate, routes, "", "", session, 409)
	call(gate, path, create, origin, session, 409)
	controller := &mockShareController{}
	a.share = controller
	for _, body := range []string{"", create, revoke} {
		call(gate, path, body, origin, nil, 401)
		call(gate, path, body, "https://other.invalid", session, 403)
	}
	call(gate, path, create, "", session, 403)
	call(a, path, "", "", nil, 404)
	call(a, path, create, "http://127.0.0.1:8088", session, 403)
	call(a, path, revoke, "http://127.0.0.1:8088", session, 403)
	call(a, routes, "", "", nil, 404)
	call(gate, routes, "", "", nil, 401)
	call(gate, routes, "", "https://other.invalid", session, 403)
	call(gate, routes, revoke, origin, session, 405)
	plan := call(gate, routes, "", "", session, 200)
	if plan.Header().Get("Content-Type") != "application/json" || !bytes.Equal(plan.Body.Bytes(), clientRoutes) || !bytes.Contains(clientRoutes, []byte("route ADD ")) {
		t.Fatal("unexpected client export")
	}
	for _, body := range []string{create + "{}", `{"action":"create","extra":true}`, `{"action":"revoke","endpoint":"home.example.org"}`} {
		call(gate, path, body, origin, session, 400)
	}
	if controller.calls != 0 {
		t.Fatal("denied request reached WireGuard")
	}
	before := call(gate, "/api/state", "", "", session, 200)
	var flags struct {
		Sharing bool `json:"sharing"`
	}
	if json.Unmarshal(before.Body.Bytes(), &flags) != nil || !flags.Sharing {
		t.Fatal("missing share tab")
	}
	if initial := status(); !initial.Enabled || !initial.Ready || initial.Active {
		t.Fatal("wrong initial status")
	}
	file := call(gate, path, create, origin, session, 200)
	if file.Header().Get("Content-Disposition") != `attachment; filename="beam2pk.conf"` || file.Header().Get("Content-Type") != "text/plain; charset=utf-8" || file.Body.String() != shareFixture {
		t.Fatal("wrong configuration download")
	}
	if !bytes.Equal(controller.issued, make([]byte, len(shareFixture))) {
		t.Fatal("download buffer not cleared")
	}
	call(gate, path, create, origin, session, 409)
	if active := status(); !active.Active || active.Endpoint != "home.example.org" || active.ViaVPN {
		t.Fatal("unexpected peer status")
	}
	beforeRoutes := controller.calls
	gotPlan := call(gate, routes, "", "", session, 200)
	if !bytes.Equal(plan.Body.Bytes(), gotPlan.Body.Bytes()) || beforeRoutes != controller.calls || controller.endpoint != "home.example.org" {
		t.Fatal("route download touched the issued WireGuard peer")
	}
	after := call(gate, "/api/state", "", "", session, 200)
	if !bytes.Equal(before.Body.Bytes(), after.Body.Bytes()) {
		t.Fatal("peer details reached general state")
	}
	resp := call(gate, path, revoke, origin, session, 200)
	var result obj
	if json.Unmarshal(resp.Body.Bytes(), &result) != nil || result["active"] != false || status().Active {
		t.Fatal("peer was not revoked")
	}
}

func TestShareVPNRequiresHealthyHomeTUN(t *testing.T) {
	controller := &mockShareController{endpoint: "home.example.org"}
	link, jobs := &fakeForward{}, &fakeJobs{}
	core := &fakeGateway{done: make(chan struct{})}
	options := &networkOptions{Mode: "tun", Scope: "home"}
	a := &app{trial: &keenetic.Trial{}, share: controller, conn: connection{core: core}, vpn: &homeVPN{network: options, link: link, jobs: jobs}}
	a.trial.UseProfiles()
	check := func(want, unknown bool) {
		t.Helper()
		w := httptest.NewRecorder()
		a.serveShare(w, httptest.NewRequest(http.MethodGet, "https://home.example.org/api/share", nil))
		var got keenetic.ShareStatus
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Active || got.ViaVPN != want || got.PathUnknown != unknown {
			t.Fatalf("expected viaVPN=%v, pathUnknown=%v", want, unknown)
		}
	}
	check(false, true)
	a.conn.checked = time.Now().Add(-keenetic.LeaseTime).Unix()
	check(false, true)
	a.conn.checked = time.Now().Unix()
	check(false, true) // HTTPS alone cannot confirm the forwarding lease.
	a.vpn.last = a.conn.checked
	check(true, false)
	a.conn.expires = time.Now().Unix()
	check(false, true)
	a.conn.expires = 0
	options.Mode = "tproxy"
	check(false, false)
	options.Mode, options.Scope = "tun", "selected"
	check(false, false)
	options.Scope = "home"
	link.closed = true
	check(false, true)
	link.closed, jobs.closed = false, true
	check(false, true)
	jobs.closed = false
	close(core.done)
	check(false, true)
}
