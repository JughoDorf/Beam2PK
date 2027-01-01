package web

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
)

func panelAction(t *testing.T, c command) *http.Request {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/action", bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Beam2PK", "1")
	return r
}

// Model a client that has stopped receiving data. Watchdog and stop actions
// must be able to acquire the app lock before the first byte goes on the wire.
type lockProbeWriter struct {
	*httptest.ResponseRecorder
	app  *app
	held bool
}

func (w *lockProbeWriter) WriteHeader(code int) {
	if w.app.mu.TryLock() {
		w.app.mu.Unlock()
	} else {
		w.held = true
	}
	w.ResponseRecorder.WriteHeader(code)
}

func TestResponseDoesNotHoldWatchdogLock(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	id := a.lib.Current().Selected
	for _, tc := range []struct {
		name string
		req  *http.Request
		code int
	}{
		{"state", httptest.NewRequest("GET", "/api/state", nil), 200},
		{"devices", httptest.NewRequest("GET", "/api/devices", nil), 403},
		{"favorite", panelAction(t, command{Action: "favorite", ID: id, Revision: a.lib.Revision}), 200},
		{"old tab", panelAction(t, command{Action: "favorite", ID: id, Revision: a.lib.Revision}), 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &lockProbeWriter{ResponseRecorder: httptest.NewRecorder(), app: a}
			a.panel(w, tc.req)
			if w.Code != tc.code || w.held {
				t.Fatalf("HTTP %d, watchdog lock held during write: %v", w.Code, w.held)
			}
		})
	}
}

func TestMetadataWriteFailureLeavesHomeRunning(t *testing.T) {
	for _, action := range []string{"favorite", "delete"} {
		t.Run(action, func(t *testing.T) {
			a := autoFixture(t)
			a.trial = &keenetic.Trial{}
			if _, _, err := a.apply(t.Context(), &a.lib, command{Action: "import", Text: exampleData}); err != nil {
				t.Fatal(err)
			}
			s := a.lib.Current()
			id := s.Profiles[0].ID
			if action == "delete" {
				id = a.lib.Items[0].ID
			}
			original, err := json.Marshal(a.lib)
			if err != nil {
				t.Fatal(err)
			}
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			jobs, link := &fakeJobs{}, &fakeForward{}
			a.conn = connection{core: core, since: 42}
			a.vpn = &homeVPN{link: link, jobs: jobs, network: &networkOptions{Mode: "tun", Scope: "home"}, reconnect: true}
			defer a.stop("")
			// Block only the catalog commit in this test's temporary directory.
			if err := os.Mkdir(filepath.Join(a.dir, "subs.json"), 0700); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			a.panel(rec, panelAction(t, command{Action: action, ID: id, Revision: a.lib.Revision}))
			after, err := json.Marshal(a.lib)
			if rec.Code != 500 || err != nil || !bytes.Equal(original, after) {
				t.Fatalf("catalog rollback failed, HTTP %d", rec.Code)
			}
			if a.vpn == nil || a.conn.since != 42 || a.conn.core != core || !core.Alive() || !jobs.Alive() || !link.Valid() {
				t.Fatal("unrelated metadata error stopped the home VPN")
			}
			for i := range a.lib.Items {
				if _, err := a.lib.Items[i].ProviderNodes(a.dir); err != nil {
					t.Fatal("lost provider after failed commit")
				}
			}
		})
	}
}

func TestStopTargetsOnlyDisplayedRun(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	launch := func() string {
		a.conn = connection{core: &fakeGateway{make(chan struct{}), true, "PROXY"}, since: 123}
		a.vpn = &homeVPN{link: &fakeForward{}, jobs: &fakeJobs{}, reconnect: true, network: &networkOptions{Mode: "tun", Scope: "home", Reconnect: true}}
		return a.connectionState()["runID"].(string)
	}
	stop := func(run string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		a.panel(w, panelAction(t, command{Action: "stop", RunID: run, Revision: "old"}))
		if w.Code != want {
			t.Fatalf("stop status %d, want %d", w.Code, want)
		}
		if want == 409 {
			var response struct {
				Stale bool
				State struct{ Proxy struct{ RunID string } }
			}
			if json.Unmarshal(w.Body.Bytes(), &response) != nil || !response.Stale || response.State.Proxy.RunID != a.currentRun() {
				t.Fatal("missing updated view")
			}
		}
	}
	old := launch()
	stop(old, 200)
	// Same profile, catalog revision and start second. A different browser
	// has already restarted the home network.
	current := launch()
	defer a.stop("")
	if old == current || current == "" || current == "idle" {
		t.Fatal("different launches share an identifier")
	}
	stop(old, 409)
	if !a.active() || a.currentRun() != current {
		t.Fatal("stale tab stopped the new connection")
	}
	w := httptest.NewRecorder()
	a.panel(w, panelAction(t, command{Action: "stop", RunID: current, CancelPending: true}))
	if w.Code != 409 || !a.active() {
		t.Fatal("cancelling an outdated retry stopped a recovered connection")
	}
	a.suspend(a.vpn, "test")
	if a.vpn == nil || a.currentRun() != current {
		t.Fatal("retry must retain the user's run")
	}
	interrupted := false
	a.cancelRetry = func() { interrupted = true }
	a.retryRun = current
	stop(old, 409)
	if interrupted || a.vpn == nil {
		t.Fatal("stale stop cancelled the newer retry")
	}
	stop(current, 200)
	if !interrupted || a.vpn != nil {
		t.Fatal("current stop did not cancel retry")
	}
	a.cancelRetry = nil
	launch()
	stop("", 200) // --vpn-off and earlier panel clients
	if a.active() || a.vpn != nil {
		t.Fatal("unconditional stop no longer works")
	}
}

func TestCancelPendingDoesNotInterruptAdmittedGateway(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	defer a.Shutdown()
	s := a.lib.Current()
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	link, jobs := &fakeForward{}, &fakeJobs{}
	v := &homeVPN{subscription: s.ID, profile: s.Selected, memberAtLaunch: s.Member, jobs: jobs, runID: "recovering",
		network: &networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}},
		capture: func(context.Context) (forwarding, error) { return link, nil }}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.mu.Lock()
	a.conn = connection{core: core}
	a.trialMu.Lock()
	a.retryRun, a.cancelRetry = v.runID, cancel
	a.trialMu.Unlock()
	_, _, err := a.activateGateway(ctx, s, core, v, false, false)
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// The retry handler has opened the gates but still owns cancellation
	// while persisting metadata. A stale browser must not cancel its context
	// before runCommand can see the live gateway under the operation lock.
	w := httptest.NewRecorder()
	a.panel(w, panelAction(t, command{Action: "stop", RunID: v.runID, CancelPending: true}))
	if w.Code != http.StatusConflict || ctx.Err() != nil || !core.Alive() || !link.Valid() || !jobs.Alive() || a.vpn != v {
		t.Fatal("late cancel interrupted a completed activation", w.Code)
	}
	w = httptest.NewRecorder()
	a.panel(w, panelAction(t, command{Action: "stop", RunID: v.runID}))
	if w.Code != http.StatusOK || ctx.Err() != context.Canceled || core.Alive() || link.Valid() || jobs.Alive() || a.vpn != nil {
		t.Fatal("explicit stop did not release the active connection", w.Code)
	}
}

func TestCleanupFailureDoesNotConfirmDirectEvenAfterAnotherStop(t *testing.T) {
	for _, step := range []string{"before handle", "manual stop", "shutdown"} {
		t.Run(step, func(t *testing.T) {
			a := savedVPN(t, "tproxy", "selected", true)
			old := a.vpn
			switch step {
			case "before handle":
				a.stop("")
				a.stop(keenetic.ErrCleanup.Error())
			case "manual stop":
				old.link = &missingHooks{cleanup: keenetic.ErrCleanup}
				a.stop("")
			case "shutdown":
				old.link = &missingHooks{cleanup: keenetic.ErrCleanup}
				a.Shutdown()
			}
			requireNoBootMarker(t, a)
			if a.vpn != nil || a.conn.core != nil || old.jobs.Alive() {
				t.Fatal("retained an unsafe session")
			}
			state := a.connectionState()
			if state["cleanupPending"] != true || state["route"] != "UNKNOWN" || state["confirmed"] != false ||
				a.lastFault == nil || a.lastFault.Stage != "Очистка правил" {
				t.Fatal("the direct route cannot be inferred after a cleanup error")
			}
			raw, err := os.ReadFile(filepath.Join(a.dir, "state.json"))
			var saved struct{ Route string }
			if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Route != "UNKNOWN" {
				t.Fatal("cleanup failure not persisted")
			}
			restarted := &app{dir: a.dir}
			restarted.restoreCaptureStatus()
			if !restarted.cleanupPending || restarted.connectionState()["route"] != "UNKNOWN" {
				t.Fatal("restart concealed unconfirmed cleanup")
			}
			if err := restarted.storeCaptureStatus("INACTIVE", ""); err != nil {
				t.Fatal(err)
			}
			clean := &app{dir: a.dir}
			clean.restoreCaptureStatus()
			if clean.cleanupPending {
				t.Fatal("explicitly confirmed cleanup remained pending")
			}
			if step != "shutdown" {
				w := httptest.NewRecorder()
				a.panel(w, panelAction(t, command{Action: "stop"}))
				if w.Code == http.StatusOK || a.connectionState()["route"] != "UNKNOWN" {
					t.Fatal("repeated stop concealed an unconfirmed cleanup")
				}
			}
		})
	}
}

func TestStaleCatalogReturnsUpdatedViewWithoutReplayingEdit(t *testing.T) {
	a := autoFixture(t)
	id := a.lib.Current().Selected
	c := command{Action: "favorite", ID: id, Revision: a.lib.Revision}
	first := httptest.NewRecorder()
	a.panel(first, panelAction(t, c))
	if first.Code != 200 {
		t.Fatal(first.Code)
	}
	before, _ := json.Marshal(a.lib)
	w := httptest.NewRecorder()
	a.panel(w, panelAction(t, c))
	after, _ := json.Marshal(a.lib)
	var response struct {
		Stale bool
		State struct{ Revision string }
	}
	if w.Code != 409 || json.Unmarshal(w.Body.Bytes(), &response) != nil || !response.Stale || response.State.Revision != a.lib.Revision || !bytes.Equal(before, after) {
		t.Fatal("old edit was repeated or current state missing")
	}
}

func TestBriefStatusWhileProviderOwnsLock(t *testing.T) {
	a := autoFixture(t)
	a.retryRun = "pending-run"
	a.mu.Lock()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/state", nil)
	r.Header.Set("X-Beam2PK-Status", "brief")
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.panel(w, r)
	}()
	select {
	case <-done:
		a.mu.Unlock()
	case <-time.After(2 * time.Second):
		a.mu.Unlock()
		<-done
		t.Fatal("status waited for the provider")
	}
	var response struct {
		Proxy struct {
			RunID     string
			Restoring bool
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil ||
		!response.Proxy.Restoring || response.Proxy.RunID != "pending-run" ||
		bytes.Contains(w.Body.Bytes(), []byte("profiles")) || bytes.Contains(w.Body.Bytes(), []byte("selected")) {
		t.Fatal("invalid recovery status")
	}
	a.retryRun = ""
	full := httptest.NewRecorder()
	a.panel(full, r)
	if !bytes.Contains(full.Body.Bytes(), []byte("profiles")) {
		t.Fatal("full view not restored")
	}
}

func TestConcurrentDiagnosticsDoNotBlockStop(t *testing.T) {
	a := autoFixture(t)
	link, jobs := &fakeForward{}, &fakeJobs{}
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	a.conn = connection{core: core}
	a.vpn = &homeVPN{link: link, jobs: jobs, reconnect: true}
	a.metricsMu.Lock()
	defer a.metricsMu.Unlock()
	code, _ := a.diagnosticSnapshot(t.Context())
	if code != 409 {
		t.Fatal("duplicate diagnostic accepted")
	}
	old := a.lib.Revision
	r := panelAction(t, command{Action: "stop", RunID: a.currentRun()})
	w := httptest.NewRecorder()
	a.panel(w, r)
	if w.Code != 200 || link.Valid() || jobs.Alive() || core.Alive() || a.lib.Revision != old {
		t.Fatal("diagnostics affected stop or saved settings")
	}
}

// Hold the client's write open while the second device issues a stop.
// The state snapshot must remain independently encodable after the stop.
type delayedClient struct {
	*httptest.ResponseRecorder
	started chan struct{}
	resume  chan struct{}
}

func (d *delayedClient) WriteHeader(code int) {
	close(d.started)
	<-d.resume
	d.ResponseRecorder.WriteHeader(code)
}

func TestStopDuringSlowStateResponse(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	link, jobs := &fakeForward{}, &fakeJobs{}
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	a.conn = connection{core: core, since: 123}
	a.vpn = &homeVPN{link: link, jobs: jobs, network: &networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "services", Presets: []string{"ai"}}}}
	id := a.currentRun()
	writer := &delayedClient{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.panel(writer, httptest.NewRequest("GET", "/api/state", nil))
	}()
	<-writer.started
	if !a.mu.TryLock() {
		close(writer.resume)
		<-done
		t.Fatal("slow client held the lock")
	}
	a.mu.Unlock()
	w := httptest.NewRecorder()
	a.panel(w, panelAction(t, command{Action: "stop", RunID: id}))
	close(writer.resume)
	<-done
	var old struct {
		Proxy struct {
			Running bool
			RunID   string
			Network networkOptions
		}
	}
	if w.Code != 200 || !link.closed || !jobs.closed || core.Alive() {
		t.Fatal("stop was blocked")
	}
	if json.Unmarshal(writer.Body.Bytes(), &old) != nil || !old.Proxy.Running || old.Proxy.RunID != id || old.Proxy.Network.Routing.Mode != "services" {
		t.Fatal("stale response changed during stop")
	}
}
