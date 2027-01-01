package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

// Keep even unexpected branches inside the fixture. The only persisted
// files belong to the temporary directory created by the original panel.
func queueIsolatedBoot(t *testing.T, a *app, jobs checks) *homeVPN {
	t.Helper()
	err := a.queueBoot(func(v *homeVPN) (checks, error) {
		v.wan.tr = wanRoundTrip(func(*http.Request) (*http.Response, error) {
			t.Error("unexpected direct request")
			return nil, context.Canceled
		})
		return jobs, nil
	})
	if err != nil || a.vpn == nil || !a.vpn.booting || a.vpn.link != nil || a.conn.core != nil ||
		a.connectionState()["confirmed"] != false || a.connectionState()["route"] != "DIRECT" {
		t.Fatal("boot must await a verified path", err)
	}
	return a.vpn
}

func TestPanelRestartRequiresCompleteOutage(t *testing.T) {
	for _, scenario := range []string{"online", "last fallback", "incomplete", "all failed"} {
		t.Run(scenario, func(t *testing.T) {
			a := reopenVPN(t, savedVPN(t, "tproxy", "selected", true), "first")
			defer a.Shutdown()
			jobs := &fakeJobs{}
			v := queueIsolatedBoot(t, a, jobs)
			if !v.checkOutage || v.waitSaved {
				t.Fatal("same boot is not permission to reconnect")
			}
			requireBootMarker(t, a, "first", nil)
			calls := 0
			v.wan.tr = wanRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if scenario == "online" {
					return wanResponse(204, ""), nil
				}
				if scenario == "last fallback" && r.URL.Hostname() == "ya.ru" {
					return wanResponse(200, yaText), nil
				}
				return nil, context.DeadlineExceeded
			})
			if scenario == "incomplete" {
				v.direct = func(context.Context) bool {
					v.wan.last.Store(&wanSample{Attempts: 2, Failures: 1})
					return false
				}
			}
			a.checkHome(t.Context(), v, true)
			if calls != 0 || !v.checkOutage || a.vpn != v {
				t.Fatal("manual refresh consumed the outage check")
			}
			a.checkHome(t.Context(), v, false)
			want := map[string]int{"online": 1, "last fallback": 3, "incomplete": 0, "all failed": 3}
			if calls != want[scenario] || v.link != nil || a.conn.core != nil || v.failures != 0 || v.waits != 0 {
				t.Fatal("incorrect outage probe or premature launch", calls)
			}
			if scenario == "all failed" {
				if !v.waitSaved || v.checkOutage || a.vpn != v || !jobs.Alive() || v.wanWait.since.IsZero() {
					t.Fatal("confirmed WAN failure did not become a saved wait")
				}
				requireBootMarker(t, a, "first", &bootWait{})
				a.stop("")
			}
			if a.vpn != nil || jobs.Alive() {
				t.Fatal("unexpected pending launch")
			}
			requireNoBootMarker(t, a)
		})
	}
}

func TestOneShotBootConsumesPermissionOnWANFailure(t *testing.T) {
	a := reopenVPN(t, savedVPN(t, "tun", "client", false), "second")
	defer a.Shutdown()
	jobs := &fakeJobs{}
	v := queueIsolatedBoot(t, a, jobs)
	requireNoBootMarker(t, a)
	calls := 0
	v.direct = func(context.Context) bool { calls++; return false }
	a.checkHome(t.Context(), v, false)
	v.retryAt = time.Time{}
	a.checkHome(t.Context(), v, false)
	if calls != 1 || jobs.Alive() || a.vpn != nil || v.waitSaved || a.conn.core != nil || v.link != nil {
		t.Fatal("single boot attempt persisted without reconnect consent")
	}
	requireNoBootMarker(t, a)
}

func TestSavedWaitSurvivesServiceAndRouterRestarts(t *testing.T) {
	for _, engine := range []string{"mihomo", "xray"} {
		for _, mode := range []string{"tun", "tproxy"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				checkSavedWait(t, engine, mode)
			})
		}
	}
}

// Exercise the web/engine boundary. The provider changes a rule without
// changing either VLESS endpoint and reverses the saved member order.
// The mock only observes the new document and models an engine refusal.
func TestWANRestartUsesFreshProviderRulesOnPinnedServer(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		t.Run(mode, func(t *testing.T) {
			o := networkOptions{Mode: mode, AutoMode: true, Scope: "home", AutoStart: true,
				Reconnect: true, Routing: probe.RouteOptions{Mode: "provider"}}
			a, host := armPlanFixture(t, "xray", o)
			defer func() { a.Shutdown() }()
			s := a.lib.Current()
			id, selected, member, file := s.ID, s.Selected, s.Member, s.Provider
			for i, target := range []string{"local", "deny", "other"} {
				if i != 0 {
					a = reopenVPN(t, a, "restart")
				}
				jobs := &fakeJobs{}
				v := queueIsolatedBoot(t, a, jobs)
				online := false
				v.direct = func(context.Context) bool { return online }
				requests, starts, captures := 0, 0, 0
				a.bindRetry = func(_ context.Context, current *homeVPN) error {
					current.capture = func(context.Context) (forwarding, error) {
						captures++
						return &fakeForward{}, nil
					}
					return nil
				}
				a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
					requests++
					raw := `[{"remarks":"group","outbounds":[{"tag":"chosen",` + outbound + north + `]}},` +
						`{"tag":"other",` + outbound + west + `]}},{"tag":"local","protocol":"freedom"},` +
						`{"tag":"deny","protocol":"blackhole"}],"routing":{"rules":[{"type":"field",` +
						`"domain":["full:assets.invalid"],"outboundTag":"` + target + `"}]}}]`
					fresh, err := subs.Parse([]byte(raw))
					fresh.Kind, fresh.Source = "url", src
					return fresh, err
				}
				a.openNetwork = func(_ context.Context, _ *subs.Subscription, opt networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
					starts++
					var doc struct {
						Routing struct {
							Rules []struct{ OutboundTag string }
						}
					}
					if json.Unmarshal(p.XrayJSON, &doc) != nil || len(doc.Routing.Rules) != 1 ||
						doc.Routing.Rules[0].OutboundTag != target || opt.Routing.Mode != "provider" ||
						opt.Mode != mode || !opt.AutoMode || short || exclude != "" || !recoveryExitMatches(p, nodes, host) {
						t.Fatal("stale policy or changed exit after restart")
					}
					if target == "other" {
						return nil, probe.Result{}, "", probe.ErrExitPolicy
					}
					return &fakeGateway{make(chan struct{}), true, "PROXY"}, ok204(10), p.Pinned, nil
				}
				func() {
					a.mu.Lock()
					defer a.mu.Unlock()
					a.checkHome(t.Context(), v, false)
					if requests != 0 || !v.waitSaved || v.link != nil {
						t.Fatal("requested a profile or admitted traffic before WAN")
					}
					online = true
					v.retryAt = time.Time{}
					a.checkHome(t.Context(), v, false)
					current := a.lib.Current()
					if requests != 1 || starts != 1 || current.ID != id || current.Selected != selected ||
						current.Member != member || current.Provider != file || len(current.Profiles[0].XrayJSON) != 0 {
						t.Fatal("unexpected retries or provider state mutation", a.conn.message)
					}
					if target == "other" {
						if captures != 0 || jobs.Alive() || a.vpn != nil || a.conn.core != nil ||
							a.lastFault == nil || a.lastFault.Reason != probe.ErrExitPolicy.Error() {
							t.Fatal("incompatible new policy did not stop safely")
						}
						requireNoBootMarker(t, a)
						return
					}
					if captures != 1 || a.connectionState()["confirmed"] != true {
						t.Fatal("missing fresh admission")
					}
					a.suspend(v, "offline")
					if !v.waitSaved || v.link != nil || a.conn.core != nil {
						t.Fatal("lost offline wait after policy refresh")
					}
				}()
			}
		})
	}
}

func checkSavedWait(t *testing.T, engine, mode string) {
	t.Helper()
	a, host := recoveryPanel(t, engine)
	original := a.lib.Current()
	fetch := a.fetch
	clients := []string{"02:00:00:00:00:31", "02:00:00:00:00:32"}
	o := networkOptions{Mode: mode, Scope: "selected", Clients: slices.Clone(clients), Reconnect: true,
		AutoStart: true, Routing: probe.RouteOptions{Mode: "ru"}}
	a.boot = &bootIdentity{"first", "bridge"}
	v := &homeVPN{subscription: original.ID, profile: original.Selected, memberAtLaunch: original.Member, network: &o,
		reconnect: true, failures: 3, waits: 7, jobs: &fakeJobs{}, link: &fakeForward{}}
	a.vpn = v
	if a.storeOptions(o) != nil || a.armBoot(original, v) != nil {
		t.Fatal("failed to arm fixture")
	}
	a.suspend(v, "offline")
	budget := &bootWait{Failures: 3, Waits: 7}
	requireBootMarker(t, a, "first", budget)
	initial, err := os.Stat(a.bootPath())
	if err != nil {
		t.Fatal(err)
	}
	var jobs *standbyJobs
	for _, boot := range []string{"first", "second", "third"} {
		previous := v
		a = reopenVPN(t, a, boot)
		if previous.jobs.Alive() {
			t.Fatal("schedule survived panel shutdown")
		}
		jobs = &standbyJobs{}
		v = queueIsolatedBoot(t, a, jobs)
		if !v.waitSaved || v.checkOutage || v.profile != original.Selected || v.subscription != original.ID ||
			v.memberAtLaunch != original.Member || v.network.Mode != mode || v.network.Scope != "selected" ||
			v.network.Routing.Mode != "ru" || !slices.Equal(v.network.Clients, clients) {
			t.Fatal("lost original permission or selection", boot)
		}
		v.direct = func(context.Context) bool { return false }
		for range 4 {
			v.retryAt = time.Time{}
			a.checkHome(t.Context(), v, false)
			if a.vpn != v || !jobs.Alive() || !v.waitSaved || v.failures != 3 || v.waits != 7 ||
				v.link != nil || a.conn.core != nil || v.wanWait.since.IsZero() {
				t.Fatal("offline check changed the saved session", boot)
			}
		}
		current, err := os.Stat(a.bootPath())
		if err != nil || !os.SameFile(initial, current) || !current.ModTime().Equal(initial.ModTime()) ||
			!jobs.standby || jobs.enters != 1 || jobs.leaves != 0 {
			t.Fatal("offline polling replaced the marker or duplicated scheduling", boot)
		}
		requireBootMarker(t, a, "first", budget)
	}

	// First connection after WAN recovery. Both original catalogs have a
	// reordered response. Installation of packet gates must be the last step.
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.stop("")
	bound, fetched, opened, captured := 0, 0, 0, 0
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	link := &fakeForward{}
	v.direct = func(context.Context) bool { return true }
	a.bindRetry = func(_ context.Context, current *homeVPN) error {
		bound++
		requireBootMarker(t, a, "first", budget)
		if current != v || !v.waitSaved || jobs.standby || jobs.leaves != 1 || fetched != 0 || v.failures != 3 {
			t.Fatal("shortcut around protected wait or lost authorization")
		}
		v.capture = func(context.Context) (forwarding, error) {
			captured++
			if a.conn.core != core || !core.Alive() || !jobs.Alive() || opened != 1 || !slices.Equal(v.network.Clients, clients) {
				t.Fatal("captured an unverified scope or core")
			}
			return link, nil
		}
		return nil
	}
	a.fetch = func(ctx context.Context, src subs.Source) (subs.Subscription, error) {
		fetched++
		requireCatalogReservation(t, a, 3, 7, 1)
		if bound != 1 || src != original.Source {
			t.Fatal("provider changed or premature provider request")
		}
		return fetch(ctx, src)
	}
	a.openNetwork = func(_ context.Context, sub *subs.Subscription, settings networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
		opened++
		requireNoBootMarker(t, a)
		if fetched != 1 || settings.Mode != mode || settings.Scope != "selected" || !slices.Equal(settings.Clients, clients) ||
			sub.ID != original.ID || sub.Member != original.Member || sub.NativeXray != (engine == "xray") ||
			short || exclude != "" || p.ID != original.Selected || !recoveryExitMatches(p, nodes, host) {
			t.Fatal("recovery switched the selected core, profile, endpoint or clients")
		}
		return core, ok204(21), p.Pinned, nil
	}
	v.retryAt = time.Time{}
	a.checkHome(t.Context(), v, false)
	if a.vpn != v || v.link != link || v.booting || v.waitSaved || captured != 1 || v.failures != 4 ||
		v.waits != 7 || a.connectionState()["confirmed"] != true || a.connectionState()["route"] != "PROXY" {
		t.Fatal("missing verified connection or premature reset of budgets")
	}
	requireBootMarker(t, a, "third", nil)
	a.checkHome(t.Context(), v, true)
	for range 3 {
		a.checkHome(t.Context(), v, false)
	}
	if v.failures != 4 || v.waits != 7 || v.stable != 3 {
		t.Fatal("manual verification replenished the retry budget")
	}
	a.checkHome(t.Context(), v, false)
	if v.failures != 0 || v.waits != 0 || v.link != link || !link.Valid() || !core.Alive() || opened != 1 {
		t.Fatal("four healthy renewals failed to reset the budget")
	}
	a.stop("")
	requireNoBootMarker(t, a)
	if jobs.Alive() || link.Valid() || core.Alive() {
		t.Fatal("stop retained a recovered resource")
	}
}

func TestSavedWaitRejectsMutatedSelectionAndInvalidBudgets(t *testing.T) {
	for _, change := range []string{"endpoint", "provider", "tampered", "negative", "launch limit", "device limit", "catalog limit", "catalog negative", "missing deadline", "excessive deadline", "orphan deadline"} {
		t.Run(change, func(t *testing.T) {
			a, _ := recoveryPanel(t, "xray")
			s := a.lib.Current()
			a.boot = &bootIdentity{"before", "bridge"}
			o := networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}, AutoStart: true, Reconnect: true}
			v := &homeVPN{network: &o, profile: s.Selected, subscription: s.ID, memberAtLaunch: s.Member, reconnect: true}
			if a.storeOptions(o) != nil {
				t.Fatal("cannot save fixture settings")
			}
			// Out-of-range budgets are rejected even with a matching digest.
			wait := &bootWait{Failures: 1, Waits: 2}
			switch change {
			case "negative":
				wait.Failures = -1
			case "launch limit":
				wait.Failures = 5
			case "device limit":
				wait.Waits = 10
			case "catalog limit":
				wait.CatalogFailures, wait.CatalogRetryAt = 10, time.Now().Unix()
			case "catalog negative":
				wait.CatalogFailures, wait.CatalogRetryAt = -1, time.Now().Unix()
			case "missing deadline":
				wait.CatalogFailures = 1
			case "excessive deadline":
				wait.CatalogFailures, wait.CatalogRetryAt = 1, time.Now().Add(25*time.Hour).Unix()
			case "orphan deadline":
				wait.CatalogRetryAt = time.Now().Unix()
			}
			raw := a.boot.record("before", s, v, wait)
			if change == "tampered" {
				var record bootRecord
				if err := json.Unmarshal(raw, &record); err != nil {
					t.Fatal(err)
				}
				record.Wait.Failures = 0
				raw, _ = json.Marshal(record)
			}
			if err := os.WriteFile(a.bootPath(), raw, 0600); err != nil {
				t.Fatal(err)
			}
			next := reopenVPN(t, a, "after")
			defer next.Shutdown()
			s = next.lib.Current()
			switch change {
			case "endpoint":
				members := s.Profiles[0].Members
				members[0], members[1] = members[1], members[0]
			case "provider":
				s.Provider = subs.ID()
			}
			err := next.queueBoot(func(*homeVPN) (checks, error) {
				t.Fatal("malformed restart record reached scheduler")
				return nil, nil
			})
			if !errors.Is(err, errBoot) || next.vpn != nil || next.conn.core != nil {
				t.Fatal("unexpected admission of malformed record", err)
			}
			requireNoBootMarker(t, next)
		})
	}
}

type cancellingPath struct {
	*fakeGateway
	block func(context.Context)
}

func (g *cancellingPath) Path(ctx context.Context) (string, error) {
	g.block(ctx)
	return "", ctx.Err()
}

func TestManualStopWhileRecovering(t *testing.T) {
	for _, stage := range []string{"wan", "binding", "provider", "startup", "path", "capture"} {
		t.Run(stage, func(t *testing.T) {
			first := savedVPN(t, "tun", "home", true)
			first.suspend(first.vpn, "offline")
			a := reopenVPN(t, first, "first")
			defer a.Shutdown()
			jobs := &fakeJobs{}
			v := queueIsolatedBoot(t, a, jobs)
			id := a.currentRun()
			entered, done := make(chan struct{}), make(chan struct{})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			block := func(check context.Context) {
				close(entered)
				<-check.Done()
				if !errors.Is(check.Err(), context.Canceled) {
					t.Error("manual cancellation did not interrupt the attempt")
				}
			}
			v.direct = func(check context.Context) bool {
				if stage == "wan" {
					block(check)
					return false
				}
				return true
			}
			v.capture = func(context.Context) (forwarding, error) {
				t.Error("capture during cancellation")
				return nil, errAction
			}
			if stage == "binding" {
				v.capture = nil
				a.bindRetry = func(check context.Context, _ *homeVPN) error {
					block(check)
					return check.Err()
				}
			}
			var link *fakeForward
			var core *fakeGateway
			if stage == "startup" || stage == "path" || stage == "capture" {
				// The driver may finish installing the gates just as a manual
				// cancellation arrives. Roll them back before acknowledging it.
				link = &fakeForward{}
				core = &fakeGateway{make(chan struct{}), true, "PROXY"}
				a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
					fresh, err := subs.Parse([]byte(exampleData))
					if err != nil {
						return subs.Subscription{}, err
					}
					fresh.Kind, fresh.Format, fresh.Source = "url", "Xray JSON", src
					fresh.Profiles = fresh.Profiles[1:]
					return fresh, nil
				}
				a.openNetwork = func(check context.Context, _ *subs.Subscription, _ networkOptions, _ string, _ bool, p subs.Profile, _ []subs.Node) (probe.Session, probe.Result, string, error) {
					switch stage {
					case "startup":
						block(check)
						return core, probe.Result{}, "", probe.ErrCoreHandshake
					case "path":
						return &cancellingPath{core, block}, ok204(10), p.Pinned, nil
					}
					return core, ok204(10), p.Pinned, nil
				}
				v.capture = func(check context.Context) (forwarding, error) {
					if stage != "capture" {
						t.Error("admitted interception after cancellation")
						return nil, errAction
					}
					block(check)
					return link, nil
				}
			}
			if stage == "provider" {
				a.fetch = func(check context.Context, _ subs.Source) (subs.Subscription, error) {
					block(check)
					return subs.Subscription{}, check.Err()
				}
			}
			go func() {
				defer close(done)
				a.mu.Lock()
				defer a.mu.Unlock()
				a.checkHome(ctx, v, false)
			}()
			select {
			case <-entered:
			case <-done:
				t.Fatal("never reached cancellation point")
			case <-ctx.Done():
				t.Fatal("pending request failed to start")
			}
			w := httptest.NewRecorder()
			a.panel(w, panelAction(t, command{Action: "stop", RunID: id, CancelPending: true}))
			<-done
			if w.Code != http.StatusOK || a.vpn != nil || a.conn.core != nil || v.link != nil || jobs.Alive() || !v.stopped {
				t.Fatal("manual stop failed", w.Code)
			}
			if stage == "capture" && link.Valid() || core != nil && core.Alive() || a.cleanupPending ||
				a.lastFault != nil || a.conn.message != "Восстановление отменено. VPN выключен." {
				t.Fatal("late cancellation kept a gate, a core or a misleading result")
			}
			requireNoBootMarker(t, a)
			v.retryAt = time.Time{}
			a.checkHome(t.Context(), v, false)
			next := reopenVPN(t, a, "another")
			defer next.Shutdown()
			if err := next.queueBoot(func(*homeVPN) (checks, error) {
				t.Fatal("cancelled attempt reappeared after reboot")
				return nil, nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClockWithoutMarkerOnlyOpensHTTPSAfterGrace(t *testing.T) {
	// No router adapter, real listener, cron service or system clock changes.
	a := &app{dir: t.TempDir()}
	defer a.Shutdown()
	clock := &fakeJobs{}
	var tick func(context.Context)
	start := func(fn func(context.Context)) (checks, error) {
		if tick != nil {
			t.Fatal("duplicate clock schedule")
		}
		tick = fn
		return clock, nil
	}
	opened := 0
	open := func() error { opened++; return nil }
	early := &earlyClockError{notBefore: time.Now().Add(time.Hour)}
	if err := a.waitForHomeClock(early, open, clockRequireMarker, start); !errors.Is(err, ErrEarlyClock) || tick != nil {
		t.Fatal("idle boot skipped the bounded grace period")
	}
	if err := a.waitForHomeClock(early, open, clockAllowIdle, start); err != nil || tick == nil || a.clockRun != "" {
		t.Fatal("missing HTTPS recovery or unexpected VPN permission", err)
	}
	tick(t.Context())
	if opened != 0 || !clock.Alive() || a.currentRun() != "idle" {
		t.Fatal("untrusted time opened HTTPS or armed VPN")
	}
	early.notBefore = time.Now().Add(-time.Hour)
	tick(t.Context())
	tick(t.Context())
	if opened != 1 || clock.Alive() || a.clockJob != nil || a.vpn != nil || a.conn.core != nil || a.clockRun != "" {
		t.Fatal("clock recovery must only open HTTPS once")
	}
	requireNoBootMarker(t, a)
}

func TestStopBeforeClockSyncCancelsOnlyRestartPermission(t *testing.T) {
	a := reopenVPN(t, savedVPN(t, "tproxy", "selected", true), "after")
	defer a.Shutdown()
	clock := &fakeJobs{}
	a.boot, a.clockJob, a.clockRun = nil, clock, "pending-clock"
	stop := func(id string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		a.panel(w, panelAction(t, command{Action: "stop", RunID: id, CancelPending: id != ""}))
		if w.Code != want {
			t.Fatal("wrong cancellation result", w.Code)
		}
	}
	stop("stale-clock", http.StatusConflict)
	requireBootMarker(t, a, "first", nil)
	stop("", http.StatusOK) // emergency loopback command, before LAN TLS
	requireNoBootMarker(t, a)
	if !clock.Alive() || a.currentRun() != "idle" || a.vpn != nil || a.conn.core != nil || a.state()["pendingBoot"] != false {
		t.Fatal("cancelled the HTTPS clock wait or retained restart permission")
	}
}

func TestClockHTTPSOnlyNeverAdoptsSavedVPN(t *testing.T) {
	a := reopenVPN(t, savedVPN(t, "tun", "home", true), "after")
	defer a.Shutdown()
	a.boot, a.trial = nil, nil
	clock := &fakeJobs{}
	var tick func(context.Context)
	start := func(fn func(context.Context)) (checks, error) { tick = fn; return clock, nil }
	early := &earlyClockError{notBefore: time.Now().Add(time.Hour)}
	opened := 0
	open := func() error { opened++; return nil }
	if err := a.waitForHomeClock(early, open, clockHTTPSOnly, start); err != nil {
		t.Fatal(err)
	}
	for range 7 {
		tick(t.Context())
		if opened != 0 || !clock.Alive() || a.currentRun() != "idle" || a.clockRun != "" {
			t.Fatal("late HTTPS recovery granted VPN permission")
		}
	}
	early.notBefore = time.Now().Add(-time.Hour)
	tick(t.Context())
	if opened != 1 || clock.Alive() || a.clockJob != nil || a.boot != nil || a.vpn != nil || a.conn.core != nil {
		t.Fatal("expected HTTPS only after sharing failed")
	}
	requireBootMarker(t, a, "first", nil) // no change to the user's saved state
}

func TestClockOpenRetriesRespectStopAndBudget(t *testing.T) {
	for _, mode := range []string{"stop", "repeated failure"} {
		t.Run(mode, func(t *testing.T) {
			a := reopenVPN(t, savedVPN(t, "tproxy", "selected", true), "after")
			defer a.Shutdown()
			a.boot = nil
			clock := &fakeJobs{}
			var tick func(context.Context)
			start := func(fn func(context.Context)) (checks, error) { tick = fn; return clock, nil }
			attempts := 0
			open := func() error {
				attempts++
				if attempts == 1 || mode == "repeated failure" {
					return errors.New("LAN not ready")
				}
				return nil
			}
			early := &earlyClockError{notBefore: time.Now().Add(-time.Hour)}
			if err := a.waitForHomeClock(early, open, clockRequireMarker, start); err != nil {
				t.Fatal(err)
			}
			tick(t.Context())
			if attempts != 1 || !clock.Alive() || a.clockRun == "" || a.vpn != nil || a.conn.core != nil {
				t.Fatal("first failure must keep the original pending run without launching")
			}
			want := 3
			if mode == "stop" {
				want = 2
				w := httptest.NewRecorder()
				a.panel(w, panelAction(t, command{Action: "stop", RunID: a.clockRun, CancelPending: true}))
				if w.Code != http.StatusOK || a.clockRun != "" || !clock.Alive() {
					t.Fatal("manual stop failed or suppressed HTTPS recovery")
				}
				requireNoBootMarker(t, a)
			}
			a.trial = nil // do not consult the host for a router identity
			for range 5 {
				tick(t.Context())
			}
			if attempts != want || clock.Alive() || a.clockJob != nil || a.clockRun != "" || a.vpn != nil || a.conn.core != nil {
				t.Fatal("HTTPS attempts ignored stop or exceeded retry budget", attempts)
			}
			if mode == "stop" {
				requireNoBootMarker(t, a)
			}
		})
	}
}
