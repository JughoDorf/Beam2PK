package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type missingHooks struct {
	fakeForward
	cleanup error
}

type expiredForward struct{ fakeForward }

type firmwareForward struct {
	fakeForward
	issue error
}

func (f *firmwareForward) CheckFirewall() error { return f.issue }

func TestFirewallEventIsScoped(t *testing.T) {
	for _, scenario := range []string{"ok", "unchanged", "noRetries", "wanDown", "other", "stopped", "waiting", "oldProfile", "tproxy", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			a := autoFixture(t)
			s := a.lib.Current()
			jobs, old, next := &fakeJobs{}, &firmwareForward{issue: keenetic.ErrHooks}, &fakeForward{}
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			a.conn = connection{core: core, since: 123, best: "verified"}
			v := &homeVPN{jobs: jobs, link: old, profile: s.Selected, subscription: s.ID, reconnect: true, network: &networkOptions{Mode: "tun", Scope: "selected", Clients: []string{"02:00:00:00:00:01"}, Routing: probe.RouteOptions{Mode: "ru"}}}
			a.vpn = v
			switch scenario {
			case "unchanged":
				old.issue = nil
			case "noRetries":
				v.reconnect = false
			case "other":
				a.vpn = &homeVPN{}
			case "stopped":
				a.vpn = nil
			case "waiting":
				v.link = nil
			case "oldProfile":
				v.profile = "stale"
			case "tproxy":
				v.network.Mode = "tproxy"
			case "expired":
				old.issue = keenetic.ErrExpired
			}
			checked, captured := false, false
			v.direct = func(context.Context) bool { checked = true; return scenario != "wanDown" }
			v.capture = func(context.Context) (forwarding, error) {
				if !old.closed || !checked || v.network.Scope != "selected" || len(v.network.Clients) != 1 || v.network.Routing.Mode != "ru" {
					t.Fatal("unguarded or widened")
				}
				captured = true
				return next, nil
			}
			a.firewallEvent(t.Context(), v)
			if old.count != 0 || captured != (scenario == "ok") {
				t.Fatal("unexpected capture or renewal")
			}
			switch scenario {
			case "ok":
				if v.link != next || !core.Alive() || a.conn.since != 123 || a.conn.best != "verified" || v.last == 0 {
					t.Fatal("changed session")
				}
				a.stop("")
			case "noRetries", "wanDown", "oldProfile", "expired":
				if !old.closed || core.Alive() {
					t.Fatal("unsafe retained path")
				}
			default:
				if old.closed || checked || !core.Alive() {
					t.Fatal("unexpected check or shutdown")
				}
			}
		})
	}
}

func (f *expiredForward) Valid() bool { return false }

func TestLongNetworkSession(t *testing.T) {
	for _, end := range []string{"stop", "denied", "changed", "profile", "scheduler", "expired", "core"} {
		t.Run(end, func(t *testing.T) {
			a := autoFixture(t)
			a.mu.Lock()
			defer a.mu.Unlock()
			a.trial = &keenetic.Trial{}
			a.trial.UseProfiles()
			s := a.lib.Current()
			s.Kind, s.Format, s.NativeXray, s.ProviderRules = "url", "Xray JSON", true, true
			jobs, link := &fakeJobs{}, &expiredForward{}
			ctx := context.Background()
			v := &homeVPN{jobs: jobs, link: link, subscription: s.ID, profile: s.Selected, reconnect: true,
				network: &networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: true},
				direct:  func(context.Context) bool { return true },
				capture: func(context.Context) (forwarding, error) { t.Fatal("unverified session"); return nil, nil }}
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			a.conn = connection{core: core}
			a.vpn = v
			if end == "expired" {
				a.checkHome(ctx, v, false)
			} else {
				a.connectionState()
			}
			if !link.closed || link.count != 0 || core.Alive() || a.vpn != v || v.link != nil || v.retryAt.IsZero() {
				t.Fatal("expired link retained or no retry")
			}
			calls := 0
			a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
				calls++
				if calls == maxAttempts && end == "denied" {
					return subs.Subscription{}, subs.ErrDenied
				}
				if calls == maxAttempts && end == "changed" {
					return subs.Subscription{}, nil
				}
				return subs.Subscription{}, subs.ErrNetwork
			}
			for i := 1; i < maxAttempts; i++ {
				v.retryAt = time.Time{}
				a.checkHome(ctx, v, false)
				left := time.Until(v.retryAt)
				if calls != i || v.failures != 0 || v.catalogFailures != i || a.vpn != v || jobs.closed || v.link != nil || a.conn.core != nil || left < retryDelay(i)-2*time.Second || left > 4*time.Minute {
					t.Fatal("retry", i, calls, left, a.conn.message)
				}
				a.checkHome(ctx, v, false)
				if calls != i {
					t.Fatal("busy retry")
				}
			}
			v.retryAt = time.Time{}
			switch end {
			case "stop":
				a.stop("")
			case "profile":
				s.Selected = "changed"
			case "scheduler":
				jobs.Close()
			case "expired", "core":
				// A fresh preflight has succeeded. Exercise the real activation
				// and watchdog over a day's worth of successful 15 s ticks.
				a.vpn = nil
				s.Access, s.Notice = "", ""
				// These are independent launch failures, not provider requests.
				v.failures, v.catalogFailures = maxAttempts-1, 0
				newLink := &fakeForward{}
				v.capture = func(context.Context) (forwarding, error) { return newLink, nil }
				newCore := &fakeGateway{make(chan struct{}), true, "PROXY"}
				a.conn = connection{core: newCore}
				if _, _, err := a.activateGateway(ctx, s, newCore, v, false, true); err != nil {
					t.Fatal(err)
				}
				if end == "core" {
					v.restarted = true
					newCore.Stop()
					a.checkHome(ctx, v, false)
					if a.vpn != v || v.link != nil || !newLink.closed || time.Until(v.retryAt) < retryDelay(maxAttempts-1)-2*time.Second {
						t.Fatal("repeated crash without backoff")
					}
				} else {
					for range 5760 {
						a.checkHome(ctx, v, false)
					}
					if newLink.count != 5760 || v.failures != 0 || !a.active() || a.vpn != v {
						t.Fatal("renewals", newLink.count)
					}
				}
				a.stop("")
			}
			a.checkHome(ctx, v, false)
			if a.vpn != nil || !jobs.closed || a.conn.core != nil || (end == "denied" && !s.Revoked) {
				t.Fatal("unsafe restart", end)
			}
		})
	}
}

func (l *missingHooks) Renew() error { return keenetic.ErrHooks }
func (l *missingHooks) Close() error {
	l.closed = true
	return l.cleanup
}

func TestNetworkLostHooksRequireCleanState(t *testing.T) {
	for _, cleanup := range []error{nil, keenetic.ErrCleanup} {
		a := autoFixture(t)
		f, j := &missingHooks{cleanup: cleanup}, &fakeJobs{}
		core := &fakeGateway{make(chan struct{}), true, "PROXY"}
		a.conn = connection{core: core, best: "still-available"}
		v := &homeVPN{link: f, jobs: j, network: &networkOptions{Mode: "tun", Scope: "home"}, direct: func(context.Context) bool { return true }, reconnect: true}
		a.vpn = v
		a.checkHome(context.Background(), v, false)
		if !f.closed || core.Alive() || v.link != nil {
			t.Fatal("old session retained")
		}
		if cleanup == nil {
			if a.vpn != v || v.retryAt.IsZero() || j.closed || v.failedExit != "" {
				t.Fatal("no retry after clean shutdown")
			}
		} else if a.vpn != nil || !j.closed || len(a.history) != 2 || a.history[0].Message != keenetic.ErrCleanup.Error() {
			t.Fatal("retry after unsafe shutdown or reason missing")
		}
	}
}

func TestRouteIssueIdentifiesEntryWithoutEchoingAddresses(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	a.trial.UseProfiles()
	s := a.lib.Current()
	s.Kind, s.Format, s.NativeXray, s.ProviderRules = "url", "Xray JSON", true, true
	for _, tc := range []struct {
		list  string
		route probe.RouteOptions
	}{
		{"vpn", probe.RouteOptions{Mode: "services", VPN: []string{"valid.example", "2gis.com"}}},
		{"vpn", probe.RouteOptions{Mode: "services", VPN: []string{"valid.example", "store.steampowered.com"}}},
		{"vpn", probe.RouteOptions{Mode: "custom", VPN: []string{"valid.example", "192.168.9.9"}}},
		{"direct", probe.RouteOptions{Mode: "custom", VPN: []string{"hidden.example"}, Direct: []string{"valid.example", "path.hidden.example"}}},
	} {
		c := command{Action: "networkStart", ID: s.Selected, Text: "network-confirm", Revision: a.lib.Revision, Options: &networkOptions{Mode: "tun", Scope: "client", Routing: tc.route}}
		body, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/api/action", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Beam2PK", "1")
		w := httptest.NewRecorder()
		a.panel(w, r)
		var resp struct {
			Issue *probe.RouteIssue `json:"routeIssue"`
		}
		if w.Code != 400 || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Issue == nil || resp.Issue.Row != 2 || resp.Issue.List != tc.list || resp.Issue.Reason == "" || a.vpn != nil || a.conn.core != nil {
			t.Fatalf("route validation did not identify %s row 2 before activation, HTTP %d", tc.list, w.Code)
		}
		for _, raw := range append(tc.route.VPN, tc.route.Direct...) {
			if strings.Contains(w.Body.String(), raw) {
				t.Fatal("draft address in response")
			}
		}
	}
}

func TestManualConflictsRejectedBeforeGateway(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	a.trial.UseProfiles()
	s := a.lib.Current()
	s.Kind, s.Format, s.NativeXray, s.ProviderRules = "url", "Xray JSON", true, true
	for _, route := range []probe.RouteOptions{
		{Mode: "services", VPN: []string{"2gis.com"}},
		{Mode: "services", VPN: []string{"store.steampowered.com"}},
		{Mode: "services", VPN: []string{"192.168.9.9"}},
		{Mode: "custom", VPN: []string{"example.org"}, Direct: []string{"files.example.org"}},
	} {
		opts := networkOptions{Mode: "tun", Scope: "client", Routing: route}
		r := httptest.NewRequest("POST", "/api/action", nil)
		changed, _, err := a.networkStart(r, s, command{ID: s.Selected, Text: "network-confirm", Options: &opts})
		var issue *probe.RouteIssue
		if changed || !errors.Is(err, probe.ErrRoutes) || !errors.As(err, &issue) || issue.Row != 1 ||
			!strings.Contains(err.Error(), "строка 1") || a.vpn != nil || a.conn.core != nil {
			t.Fatalf("invalid route reached preflight: %v", err)
		}
	}
}

func TestGroupedConflictKeepsSubmittedRow(t *testing.T) {
	o := networkOptions{
		Mode: "tproxy", Scope: "home",
		Routing: probe.RouteOptions{Mode: "services", VPN: []string{"first.example"}},
		Groups: []routeGroup{
			{Name: "off", Entries: []string{"skip.example"}},
			{Name: "on", Enabled: true, Entries: []string{"second.example", "store.steampowered.com"}},
		},
	}
	var issue *probe.RouteIssue
	if err := o.validatePolicy(true); !errors.As(err, &issue) || issue.Row != 3 || issue.List != "vpn" {
		t.Fatal("enabled group lost its original row", err)
	}
	o.Groups[1].Enabled = false
	if !errors.Is(o.validatePolicy(true), probe.ErrRoutes) || !errors.Is(o.validate(), probe.ErrRoutes) {
		t.Fatal("invalid inactive group bypassed validation")
	}
}

func TestFreshRouterRecommendsSmartWithoutChangingSavedChoice(t *testing.T) {
	a := rotationPanel(t, renewedCatalog(t))
	for _, tt := range []struct {
		native bool
		mode   string
	}{{true, "smart"}, {false, "smart"}} {
		s := a.lib.Current()
		s.NativeXray, s.SplitRU, s.ProviderRules = tt.native, !tt.native, tt.native
		o := a.networkSettings()
		if o.Routing.Mode != tt.mode || !o.compatible(s) || o.Scope != "client" || !o.Reconnect || o.validate() != nil || a.state()["probeRouting"] != tt.mode {
			t.Fatalf("unexpected fresh route: %+v", o)
		}
		if strings.Join(o.Routing.Presets, ",") != "chatgpt,youtube" {
			t.Fatal("missing visible defaults")
		}
		o.Routing = probe.RouteOptions{Mode: "ru"}
		if err := a.storeOptions(o); err != nil {
			t.Fatal(err)
		}
		if a.networkSettings().Routing.Mode != "ru" || a.state()["probeRouting"] != "ru" {
			t.Fatal("explicit choice was lost")
		}
	}
}

func TestNetworkChoice(t *testing.T) {
	a := autoFixture(t)
	if def := a.networkSettings(); def.Routing.Mode != "ru" || def.Scope != "client" {
		t.Fatal("fresh install must limit initial scope and bypass RU and Steam", def)
	}
	o := networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "provider"}, Reconnect: true}
	if e := o.validate(); e != nil {
		t.Fatal(e)
	}
	if e := a.storeOptions(o); e != nil || a.networkSettings().Scope != "home" || a.networkSettings().Routing.Mode != "provider" {
		t.Fatal(e)
	}
	o.Scope = "selected"
	if o.validate() == nil {
		t.Fatal("empty list")
	}
	o.Clients = []string{"02:00:00:00:00:21"}
	o.Routing.Mode = "custom"
	if o.validate() == nil {
		t.Fatal("empty rules")
	}
	o.Routing.VPN = []string{"example.org"}
	if o.validate() != nil {
		t.Fatal("valid rule")
	}
	o.Scope = "home"
	if o.validate() == nil {
		t.Fatal("wrong selection")
	}
	for i := 0; i < 20; i++ {
		a.record("Старт")
	}
	if len(a.history) != 16 {
		t.Fatal("unbounded history")
	}
}

func TestOverlayPersistenceAndRouting(t *testing.T) {
	a := autoFixture(t)
	for _, mode := range []string{"provider", "global", "ru", "custom", "services", "smart"} {
		o := networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: mode},
			Overlay: &keenetic.Overlay{Target: "scope", Presets: []string{"tailscale", "easytier", "radmin"}, Extra: []string{"203.0.113.1"}}}
		if mode == "services" || mode == "smart" {
			o.Routing.Presets = []string{"youtube", "chatgpt"}
		}
		if mode == "ru" {
			o.Routing.Direct = []string{"games.example"}
		}
		if mode == "custom" || mode == "services" {
			o.Routing.VPN = []string{"example.org"}
		}
		if o.validate() != nil || a.storeOptions(o) != nil {
			t.Fatal(mode)
		}
		got := a.networkSettings()
		if got.Routing.Mode != mode || got.Overlay == nil || len(got.Overlay.Presets) != 3 || got.Overlay.Extra[0] != "203.0.113.1" {
			t.Fatal(got)
		}
		if mode == "ru" && (len(got.Routing.Direct) != 1 || got.Routing.Direct[0] != "games.example") ||
			(mode == "services" || mode == "smart") && (len(got.Routing.Presets) != 2 || got.Routing.Presets[0] != "youtube") {
			t.Fatal("lost rules", got.Routing)
		}
		if mode == "custom" || mode == "services" {
			o.Routing.VPN = []string{"203.0.113.0/24"}
			if o.validate() == nil {
				t.Fatal("conflict with forced VPN")
			}
		}
	}
}

func TestRestoreLiveTUNOnlyAfterVerifiedCleanup(t *testing.T) {
	testRestoreLiveForwarding(t, "tun")
}

func TestRestoreLiveTProxyOnlyAfterVerifiedCleanup(t *testing.T) {
	testRestoreLiveForwarding(t, "tproxy")
}

// Replay a day's worth of scheduled calls without sleeping, live networking
// or a second core. This checks state transitions, not elapsed-time uptime.
func TestTProxyRepeatedResets(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	a.conn = connection{core: core, best: "verified", expires: s.Expires}
	v := &homeVPN{jobs: &fakeJobs{}, link: &fakeForward{}, profile: s.Selected, subscription: s.ID, reconnect: true,
		network: &networkOptions{Mode: "tproxy", Scope: "home", Reconnect: true, Routing: probe.RouteOptions{Mode: "ru"}},
		direct:  func(context.Context) bool { return true }}
	a.vpn = v
	restored := 0
	v.capture = func(context.Context) (forwarding, error) {
		if v.link.Valid() {
			t.Fatal("two live packet gates")
		}
		restored++
		return &fakeForward{}, nil
	}
	for i := 1; i <= 5760; i++ {
		if i%120 == 0 {
			v.link = &missingHooks{}
		}
		a.checkHome(t.Context(), v, false)
		if a.vpn != v || !v.link.Valid() || a.conn.core != core || !core.Alive() || !v.retryAt.IsZero() || len(a.history) > 16 {
			t.Fatal("session changed unexpectedly", i)
		}
	}
	if restored != 48 {
		t.Fatal(restored)
	}
	core.valid = false
	last := v.link
	a.checkHome(t.Context(), v, false)
	if last.Valid() || core.Alive() || v.link != nil || v.retryAt.IsZero() {
		t.Fatal("failed to release interception after losing VPN")
	}
	a.stop("")
}

func TestTProxyRepairKeepsPinnedDevices(t *testing.T) {
	for _, tc := range []struct {
		scope, name string
		budget      time.Duration
	}{
		{"client", "client", 8 * time.Second},
		{"selected", "selected", 8 * time.Second},
		{"client", "client-watchdog", 30 * time.Second},
		{"selected", "selected-watchdog", 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := tc.scope
			a := autoFixture(t)
			s := a.lib.Current()
			jobs, old, next := &fakeJobs{}, &missingHooks{}, &fakeForward{}
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			a.conn = connection{core: core, best: "verified"}
			// HTTPS has its own eight-second limit, even with a long parent.
			var probes atomic.Int32
			direct := func(ctx context.Context) bool {
				probes.Add(1)
				deadline, ok := ctx.Deadline()
				return ok && time.Until(deadline) <= 8*time.Second && ctx.Err() == nil
			}
			v := &homeVPN{jobs: jobs, link: old, profile: s.Selected, subscription: s.ID, reconnect: true,
				network: &networkOptions{Mode: "tproxy", Scope: scope, Reconnect: true, Routing: probe.RouteOptions{Mode: "ru"}},
				direct:  direct}
			const mac = "02:00:00:00:00:0a"
			ip := netip.MustParseAddr("192.168.9.21")
			if scope == "client" {
				v.tunClient, v.clientMAC = ip, mac
			} else {
				v.network.Clients = []string{mac}
			}
			a.vpn = v
			parent, cancel := context.WithTimeout(t.Context(), tc.budget)
			defer cancel()
			limit, _ := parent.Deadline()
			v.capture = func(ctx context.Context) (forwarding, error) {
				deadline, bounded := ctx.Deadline()
				// Full repair may use one watchdog interval after cleanup,
				// but must always honor an earlier caller deadline.
				if !old.closed || !bounded || ctx.Err() != nil || deadline.After(limit) ||
					time.Until(deadline) > 15*time.Second || v.network.Scope != scope ||
					v.network.Mode != "tproxy" || v.network.Routing.Mode != "ru" ||
					scope == "client" && (v.tunClient != ip || v.clientMAC != mac) ||
					scope == "selected" && (len(v.network.Clients) != 1 || v.network.Clients[0] != mac) {
					t.Fatal("capture changed scope or lost deadline")
				}
				return next, nil
			}
			a.checkHome(parent, v, false)
			if a.vpn != v || v.link != next || a.conn.core != core || !core.Alive() || probes.Load() != 2 {
				t.Fatal("did not preserve the scoped session")
			}
			a.stop("")
		})
	}
}

func testRestoreLiveForwarding(t *testing.T, mode string) {
	for _, step := range []string{"ok", "cleanup", "wan", "core", "expired", "capture", "cleanupAfterCapture", "cron", "cancel", "differentProfile", "disabled", "selectionChanged", "expiryChanged"} {
		t.Run(step, func(t *testing.T) {
			a := autoFixture(t)
			s := a.lib.Current()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			jobs, old, next := &fakeJobs{}, &missingHooks{}, &fakeForward{}
			if step == "cleanup" {
				old.cleanup = keenetic.ErrCleanup
			}
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			a.conn = connection{core: core, since: 123, best: "verified"}
			v := &homeVPN{jobs: jobs, link: old, profile: s.Selected, subscription: s.ID, reconnect: step != "disabled", network: &networkOptions{Mode: mode, Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}}}
			if step == "differentProfile" {
				v.profile = "something-else"
			}
			a.vpn = v
			wanCalls, captures := 0, 0
			v.direct = func(context.Context) bool {
				wanCalls++
				if wanCalls == 2 && !old.closed {
					t.Error("gates still active")
				}
				return step != "wan" || wanCalls == 1
			}
			v.capture = func(context.Context) (forwarding, error) {
				captures++
				if !old.closed || !core.Alive() || !jobs.Alive() || wanCalls != 2 || a.vpn != v || v.network.Scope != "home" || v.network.Mode != mode {
					t.Fatal("unverified restore")
				}
				switch step {
				case "capture":
					return nil, keenetic.ErrConflict
				case "cleanupAfterCapture":
					return nil, keenetic.ErrCleanup
				case "core":
					core.Stop()
				case "expired":
					s.Expires = 1
				case "expiryChanged":
					s.Expires = time.Now().Add(time.Hour).Unix()
				case "selectionChanged":
					s.Selected = "other"
				case "cron":
					jobs.Close()
				case "cancel":
					cancel()
				}
				return next, nil
			}
			a.checkHome(ctx, v, false)
			if !old.closed || captures > 1 {
				t.Fatal("old state retained or multiple attempts")
			}
			if step == "ok" {
				if captures != 1 || v.link != next || next.closed || a.vpn != v || a.conn.core != core || !core.Alive() || a.conn.since != 123 || a.conn.best != "verified" || !v.retryAt.IsZero() || len(a.history) != 2 {
					t.Fatal("healthy gateway restarted")
				}
				if !strings.Contains(strings.ToLower(a.history[0].Message), mode) {
					t.Fatal("missing recovery mode")
				}
				a.checkHome(ctx, v, false)
				if next.count != 1 || captures != 1 {
					t.Fatal("restored path not supervised")
				}
				a.stop("")
				return
			}
			if a.conn.core != nil || core.Alive() || a.vpn != nil && a.vpn.link != nil || captures == 1 && step != "capture" && step != "cleanupAfterCapture" && !next.closed {
				t.Fatal("failed repair did not fail open")
			}
			switch step {
			case "disabled", "differentProfile", "cleanup", "wan":
				if captures != 0 {
					t.Fatal("unapproved recovery")
				}
			default:
				if captures != 1 {
					t.Fatal("recovery path not exercised")
				}
			}
			if (step == "cleanup" || step == "cleanupAfterCapture") && (a.vpn != nil || !jobs.closed) {
				t.Fatal("unsafe cleanup retry")
			}
		})
	}
}
func TestNetworkRetryDoesNotExpand(t *testing.T) {
	for _, scope := range []string{"client", "selected", "home"} {
		a := autoFixture(t)
		a.trial = &keenetic.Trial{}
		ctx := context.Background()
		f, j := &fakeForward{}, &fakeJobs{}
		core := &fakeGateway{make(chan struct{}), false, "PROXY"}
		a.conn = connection{core: core, best: "node1"}
		v := &homeVPN{link: f, jobs: j, network: &networkOptions{Mode: "tun", Scope: scope, Reconnect: true}, direct: func(context.Context) bool { return true }, reconnect: true}
		if scope == "client" {
			v.tunClient = netip.MustParseAddr("192.168.9.21")
		}
		a.vpn = v
		a.checkHome(ctx, v, false)
		if !f.closed || core.Alive() || v.link != nil || v.retryAt.IsZero() || j.closed || v.failedExit != "node1" {
			t.Fatal("not fail-open")
		}
		if a.connectionState()["route"] != "DIRECT" {
			t.Fatal("wrong route")
		}
		v.retryAt = time.Time{}
		v.capture = func(context.Context) (forwarding, error) { t.Fatal("changed subscription activated"); return nil, nil }
		v.profile = "not-matching"
		a.retryHome(ctx, v)
		if a.conn.core != nil || v.link != nil || v.network.Scope != scope {
			t.Fatal("widened")
		}
		a.stop("")
		if !j.closed || a.vpn != nil {
			t.Fatal("stop")
		}
	}
}
