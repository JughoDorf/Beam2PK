package web

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/router/mock"
	"beam2pk/internal/subs"
)

func TestRouterOnlyActions(t *testing.T) {
	a, err := NewWithPort(t.TempDir(), DefaultProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	a.trial = &keenetic.Trial{}
	if _, _, err := a.apply(t.Context(), &a.lib, command{Action: "import", Text: "vless://11111111-2222-4333-8444-555555555555@unit.invalid:443?security=tls#A"}); err != nil {
		t.Fatal(err)
	}
	s := a.lib.Current()
	id := s.Profiles[0].ID
	if s.Selected != "" {
		t.Fatal("import selected a profile")
	}
	var core mock.Router
	launches := 0
	wantLocal := true
	a.start = func(ctx context.Context, n subs.Node, port int, expires int64) (probe.Session, probe.Result, error) {
		launches++
		if core.Running || a.launchScope().LocalOnly() != wantLocal {
			t.Fatal("wrong listener scope")
		}
		core.Running = true
		if !wantLocal {
			return &core, probe.Result{}, probe.ErrAccess
		}
		return &core, ok204(22), nil
	}
	call := func(fields string, code int) {
		t.Helper()
		body := "{\"revision\":\"" + a.lib.Revision + "\"," + fields + "}"
		req := httptest.NewRequest("POST", "http://127.0.0.1:8088/api/action", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Beam2PK", "1")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("status %d for %s", w.Code, fields)
		}
		if code == 200 {
			var data struct{ Proxy map[string]any }
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Proxy["running"] != false || data.Proxy["confirmed"] != false || data.Proxy["address"] != nil || data.Proxy["system"] != nil || strings.Contains(w.Body.String(), "windowsProxy") {
				t.Fatal("unexpected session in state")
			}
		}
	}
	for _, bad := range []string{
		`"action":"start","id":"` + id + `"`, `"action":"autoStart"`,
		`"action":"diagnose","id":"` + id + `","proxyMode":"windows"`,
		`"action":"diagnose","id":"` + id + `","options":{"mode":"tproxy","scope":"home"}`,
		`"action":"diagnose","id":"missing"`, `"action":"diagnoseAuto"`, `"action":"diagnoseAuto","text":"br0-home"`,
		`"action":"networkStart","options":{"mode":"local"}`,
	} {
		call(bad, 400)
	}
	if launches != 0 {
		t.Fatal("invalid command launched a core")
	}
	call(`"action":"diagnose","id":"`+id+`"`, 400)
	call(`"action":"select","id":"`+id+`"`, 200)
	for i := 0; i < 2; i++ {
		call(`"action":"diagnose","id":"`+id+`"`, 200)
		if core.Running || a.checkOnly || a.conn.core != nil || a.vpn != nil || a.live[id].Session || !a.live[id].Partial || a.live[id].MS != 22 || launches != i+1 {
			t.Fatal("diagnostic leaked a listener or lost its result")
		}
	}
	wantLocal = false
	call(`"action":"trial","id":"`+id+`","text":"br0-35s"`, 400)
	if launches != 3 || core.Running || a.vpn != nil {
		t.Fatal("trial must launch independently and stop on failed preflight")
	}
	a.trial = keenetic.Local()
	call(`"action":"homeStart","id":"`+id+`","text":"br0-home"`, 400)
	call(`"action":"trial","id":"`+id+`","text":"br0-35s"`, 400)
	if launches != 3 {
		t.Fatal("diagnostics-only adapter attempted LAN launch")
	}
}

func TestDiagnosticCannotStopRunningSession(t *testing.T) {
	core := &mock.Router{Running: true}
	a := app{trial: &keenetic.Trial{}, conn: connection{core: core}}
	s := subs.Subscription{Kind: "local", Selected: "selected"}
	if _, _, err := a.localDiagnostic(t.Context(), &s, command{Action: "diagnose", ID: s.Selected}); err == nil || !core.Running || a.conn.core != core {
		t.Fatal("diagnostic replaced running session")
	}
}
