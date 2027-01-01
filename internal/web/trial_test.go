package web

import (
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type wanRoundTrip func(*http.Request) (*http.Response, error)

func (fn wanRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestTrialWAN(t *testing.T) {
	for _, test := range []struct {
		name          string
		first, second int
		ok            bool
		calls         int
	}{
		{"normal", 204, 0, true, 1},
		{"stall", 0, 204, true, 2},
		{"redirect", 302, 204, true, 2},
		{"portal", 200, 302, false, 2},
		{"both down", 0, 0, false, 2},
		{"no TLS", -1, -1, false, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			tr := wanRoundTrip(func(req *http.Request) (*http.Response, error) {
				if calls >= 2 || req.URL.String() != wanSites[calls].url {
					t.Fatal("wrong endpoint")
				}
				code := []int{test.first, test.second}[calls]
				calls++
				if code == 0 {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				res := wanResponse(code, "")
				if code < 0 {
					res.StatusCode = 204
					res.TLS = nil
				}
				return res, nil
			})
			w := wanVerifier{tr: tr, timeout: 20 * time.Millisecond}
			if got := w.checkTrial(context.Background()); got != test.ok || calls != test.calls {
				t.Fatal(got, calls)
			}
		})
	}
}

func TestTrialCannotPassOnDirectAlone(t *testing.T) {
	core := &fakeGateway{done: make(chan struct{}), valid: false, path: "PROXY"}
	if _, ok := healthyPaths(context.Background(), core, func(context.Context) bool { return true }); ok {
		t.Fatal("failed VPN accepted")
	}
	core.valid = true
	if _, ok := healthyPaths(context.Background(), core, func(context.Context) bool { return false }); ok {
		t.Fatal("failed WAN accepted")
	}
}

func TestTrialPeerConsent(t *testing.T) {
	tr := &keenetic.Trial{}
	r := httptest.NewRequest("POST", "https://router/api/action", nil)
	r.TLS = &tls.ConnectionState{}
	r.RemoteAddr = "127.0.0.1:2345"
	r.Header.Set("X-Forwarded-For", "192.168.9.21")
	for _, choice := range []string{"", "client-35s", tunConsent, "br0-tun-35s", "192.168.9.21", "br0-home"} {
		if got, err := trialScope(tr, r, choice); err == nil || got != nil {
			t.Fatal("unexpected access", choice)
		}
	}
	r.TLS = nil
	r.RemoteAddr = "192.168.9.21:5678"
	if got, err := trialScope(tr, r, "client-35s"); err == nil || got != nil {
		t.Fatal("no TLS")
	}
	if got, err := trialScope(tr, r, "br0-35s"); err != nil || got != tr {
		t.Fatal("full trial")
	}
}

func TestTUNExclusive(t *testing.T) {
	tr := &keenetic.Trial{}
	tr.UseProfiles()
	s := &subs.Subscription{Kind: "url", Format: "Xray JSON", Selected: "selected", NativeXray: true, ProviderRules: true}
	a := app{trial: tr}
	if !a.canTestTUN(s, "selected") || a.canTestTUN(s, "") || a.canTestTUN(s, "other") {
		t.Fatal("selection")
	}
	if _, err := a.runTUN(context.Background(), tr, s, nil); err != keenetic.ErrConflict {
		t.Fatal("no bridge TUN", err)
	}
	a.vpn = &homeVPN{}
	if a.canTestTUN(s, s.Selected) {
		t.Fatal("home already active")
	}
	a.vpn = nil
	s.Disabled = true
	if a.canTestTUN(s, s.Selected) {
		t.Fatal("disabled")
	}
	s.Disabled = false
	s.NativeXray = false
	if a.canTestTUN(s, s.Selected) {
		t.Fatal("incompatible subscription")
	}
}

func TestTrialPhaseAndResult(t *testing.T) {
	for _, active := range []bool{false, true} {
		w := httptest.NewRecorder()
		p := trialReply{w: w, progress: true}
		if active && (p.started() != nil || !w.Flushed) {
			t.Fatal("missing start signal")
		}
		p.finish(400, obj{"error": "stopped"})
		var v obj
		if json.Unmarshal(w.Body.Bytes(), &v) != nil || v["error"] != "stopped" || (w.Code == 200) != active || (w.Header().Get("X-Beam2PK-Trial") == "tun") != active {
			t.Fatal(w)
		}
	}
	r := tunReport{counted: true, tx: 30, rx: 20, tcp: 20}
	if strings.Contains(r.message(), "30") || !strings.Contains(r.message(), "TCP 20") {
		t.Fatal(r.message())
	}
	r.tcp = 0
	if !strings.Contains(r.message(), "не подтверждён") {
		t.Fatal("background TX counted")
	}
}

func TestTrialIsIsolated(t *testing.T) {
	a, e := NewWithPort(t.TempDir(), 17890)
	if e != nil {
		t.Fatal(e)
	}
	a.trial = &keenetic.Trial{}
	req := httptest.NewRequest("GET", "http://127.0.0.1:8088/api/state", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatal("non-local source allowed")
	}
	if _, _, e := a.apply(context.Background(), &a.lib, command{Action: "import", Text: exampleData}); e != nil || !a.lib.Current().SplitRU {
		t.Fatal("split routing default", e)
	}
	rec = httptest.NewRecorder()
	a.homeTrial(rec, req, command{Action: "trial"})
	if rec.Code != 409 {
		t.Fatal("unconfirmed trial")
	}
	if a.state()["router"] != true {
		t.Fatal("wrong platform")
	}
	if a.lib.Current().Source != (subs.Source{}) {
		t.Fatal("unexpected source")
	}
}

func TestTrialAbortNeverWaitsForMainLock(t *testing.T) {
	a := &app{trial: &keenetic.Trial{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.cancelTrial = cancel
	a.mu.Lock()
	defer a.mu.Unlock()
	req := httptest.NewRequest("POST", "http://127.0.0.1:8088/api/trial-stop", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Beam2PK", "1")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != 200 || ctx.Err() == nil {
		t.Fatal("cancel failed")
	}
}

func TestEmergencyStopSignalsTrialBeforeWaitingForCleanup(t *testing.T) {
	for _, action := range []string{"vpn-off", "shutdown"} {
		t.Run(action, func(t *testing.T) {
			a, err := NewWithPort(t.TempDir(), DefaultProxyPort)
			if err != nil {
				t.Fatal(err)
			}
			a.trial = &keenetic.Trial{}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a.cancelTrial = cancel
			req := panelAction(t, command{Action: "stop"})
			req.Host, req.RemoteAddr = "127.0.0.1:8088", "127.0.0.1:1234"
			w := httptest.NewRecorder()
			done := make(chan struct{})
			a.mu.Lock() // a trial owns this lock through gate removal
			go func() {
				defer close(done)
				if action == "shutdown" {
					a.Shutdown()
				} else {
					a.ServeHTTP(w, req)
				}
			}()
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
				t.Error("stop blocked behind the trial before cancelling it")
			}
			select {
			case <-done:
				t.Error("stop returned before cleanup")
			default:
			}
			a.mu.Unlock()
			<-done
			if action == "vpn-off" && w.Code != http.StatusOK {
				t.Fatal("emergency stop failed", w.Code)
			}
		})
	}
}

func TestStaleStopCannotInterruptNewTrial(t *testing.T) {
	a, err := NewWithPort(t.TempDir(), DefaultProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.cancelTrial = cancel
	for _, c := range []command{{Action: "stop", RunID: "previous"}, {Action: "stop", CancelPending: true}} {
		w := httptest.NewRecorder()
		a.panel(w, panelAction(t, c))
		if w.Code != http.StatusConflict || ctx.Err() != nil {
			t.Fatal("stale stop affected the next trial", w.Code)
		}
	}
}

func TestProviderModeRouter(t *testing.T) {
	a := &app{trial: &keenetic.Trial{}}
	a.trial.UseProfiles()
	for _, format := range []string{"Xray JSON", "YAML", "VLESS"} {
		sub := &subs.Subscription{Format: format, Kind: "url", SplitRU: true}
		a.policy(sub)
		if !a.eligibleHome(sub) || sub.SplitRU != (format != "Xray JSON") || sub.NativeXray != (format == "Xray JSON") || sub.ProviderRules != sub.NativeXray {
			t.Fatal(format)
		}
		sub.SplitRU = !sub.SplitRU
		if a.eligibleHome(sub) {
			t.Fatal("old policy admitted")
		}
	}
}
