package web

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
)

type smartShareMock struct {
	mockShareController
	active   bool
	switches int
}

func (m *smartShareMock) Guarded() bool         { return m.active }
func (m *smartShareMock) SetGuard(v bool) error { m.switches++; m.active = v; return nil }
func (m *smartShareMock) Status(v bool) keenetic.ShareStatus {
	out := m.mockShareController.Status(v)
	out.Guarded = m.active
	return out
}

func TestSmartShareKitApply(t *testing.T) {
	a, e := NewWithPort(t.TempDir(), DefaultProxyPort)
	if e != nil {
		t.Fatal(e)
	}
	a.trial = &keenetic.Trial{}
	a.trial.UseProfiles()
	m := &smartShareMock{mockShareController: mockShareController{endpoint: "203.0.113.10"}}
	a.share = m
	n := networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "smart", VPN: []string{"example.org", "video.example", "198.51.100.1", "203.0.113.128/25"}}}
	if e := a.storeOptions(n); e != nil {
		t.Fatal(e)
	}
	call := func(action, rev string, want int) string {
		t.Helper()
		method, body := "GET", ""
		if action != "" {
			method = "POST"
			data, _ := json.Marshal(obj{"action": action, "revision": rev, "endpoint": m.endpoint})
			body = string(data)
		}
		r := httptest.NewRequest(method, "https://panel.invalid/api/share", strings.NewReader(body))
		w := httptest.NewRecorder()
		a.serveShare(w, r)
		if w.Code != want {
			t.Fatalf("%s: %d %s", action, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	result := call("", "", 200)
	const revision = "780ffd6749c1"
	if !strings.Contains(result, revision) || strings.Contains(result, "PrivateKey") {
		t.Fatal(result)
	}
	call("smart", "stale", 409)
	a.vpn = &homeVPN{}
	call("smart", revision, 409)
	a.vpn = nil
	a.bootStopPending = true
	call("smart", revision, 409)
	a.bootStopPending = false
	if m.switches != 0 {
		t.Fatal("stale, running or stop-pending change")
	}
	call("smart", revision, 200)
	if !m.active || m.switches != 1 || !strings.Contains(call("", "", 200), `"guarded":true`) {
		t.Fatal("guard not armed")
	}
	call("full", "", 200)
	if m.active || m.switches != 2 || m.endpoint != "203.0.113.10" {
		t.Fatal("peer changed")
	}
}
