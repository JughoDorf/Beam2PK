package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"beam2pk/internal/watchdog"
)

func requireNoBootMarker(t *testing.T, a *app) {
	t.Helper()
	if _, err := os.Lstat(a.bootPath()); !os.IsNotExist(err) {
		t.Fatal("restart permission was not revoked", err)
	}
}

func requireBootMarker(t *testing.T, a *app, boot string, wait *bootWait) {
	t.Helper()
	raw, err := os.ReadFile(a.bootPath())
	var saved bootRecord
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Boot != boot ||
		(saved.Wait == nil) != (wait == nil) || wait != nil && *saved.Wait != *wait {
		t.Fatal("wrong boot or waiting budget", err)
	}
	if bytes.Contains(raw, []byte("private-")) || bytes.Contains(raw, []byte("provider.invalid")) ||
		bytes.Contains(raw, []byte(a.lib.Current().ID)) {
		t.Fatal("private subscription data in restart permission")
	}
}

func savedVPN(t *testing.T, mode, scope string, reconnect bool) *app {
	t.Helper()
	a := autoFixture(t)
	a.boot = &bootIdentity{"first", "bridge"}
	s := a.lib.Current()
	s.Kind, s.Format, s.NativeXray, s.ProviderRules = "url", "Xray JSON", true, true
	s.Source.URL = "https://provider.invalid/private-subscription"
	s.Source.HWID = "private-device-id"
	o := networkOptions{Mode: mode, Scope: scope, Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: reconnect, AutoStart: true}
	v := &homeVPN{jobs: &fakeJobs{}, link: &fakeForward{}, subscription: s.ID, profile: s.Selected, network: &o, reconnect: reconnect, memberAtLaunch: s.Member}
	switch scope {
	case "selected":
		o.Clients = []string{"02:00:00:00:00:31"}
	case "client":
		v.tunClient = netip.MustParseAddr("192.168.9.11")
		v.clientMAC = "02:00:00:00:00:11"
	}
	a.vpn = v
	if a.lib.Save(a.dir) != nil || a.storeOptions(o) != nil || a.armBoot(s, v) != nil {
		t.Fatal("saving")
	}
	requireBootMarker(t, a, "first", nil)
	return a
}

func reopenVPN(t *testing.T, a *app, id string) *app {
	t.Helper()
	a.Shutdown()
	next, e := NewWithPort(a.dir, DefaultProxyPort)
	if e != nil {
		t.Fatal(e)
	}
	trial := &keenetic.Trial{}
	trial.UseProfiles()
	if e := next.EnableTrial(trial); e != nil {
		t.Fatal(e)
	}
	// EnableTrial configures the production launcher. A future regression
	// in preflight ordering must never contact a provider or bind a device.
	next.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		t.Error("unexpected provider request")
		return subs.Subscription{}, subs.ErrNetwork
	}
	next.openNetwork = func(context.Context, *subs.Subscription, networkOptions, string, bool, subs.Profile, []subs.Node) (probe.Session, probe.Result, string, error) {
		t.Error("unexpected attempt to start a core")
		return nil, probe.Result{}, "", probe.ErrCore
	}
	next.bindRetry = func(context.Context, *homeVPN) error {
		t.Error("unexpected network activation")
		return errAction
	}
	next.boot = &bootIdentity{id, "bridge"}
	return next
}

func TestBootRetainsExactServiceSelection(t *testing.T) {
	for _, ids := range [][]string{{"chatgpt"}, {"youtube", "gemini"}, {"claude", "gemini", "chatgpt"}, {"games", "ai", "video", "chat"}, {"youtube", "ai"}} {
		a := savedVPN(t, "tun", "selected", true)
		o := a.vpn.network
		o.Routing = probe.RouteOptions{Mode: "services", Presets: slices.Clone(ids), VPN: []string{"work.example"}}
		if a.storeOptions(*o) != nil || a.armBoot(a.lib.Current(), a.vpn) != nil {
			t.Fatal("arm", ids)
		}
		a = reopenVPN(t, a, "second")
		if got := a.networkSettings().Routing; got.Mode != "services" || !slices.Equal(got.Presets, ids) || got.CheckSelection {
			t.Fatal("settings changed", got)
		}
		called := false
		err := a.queueBoot(func(v *homeVPN) (checks, error) {
			called = true
			got := v.network.Routing
			if v.network.Scope != "selected" || got.Mode != "services" || !slices.Equal(got.Presets, ids) || !slices.Equal(got.VPN, o.Routing.VPN) {
				t.Fatal("boot changed routes", got)
			}
			return &fakeJobs{}, nil
		})
		if !called || err != nil {
			t.Fatal("boot failed", ids, err)
		}
	}
}

func TestBootWithOverlay(t *testing.T) {
	for _, changed := range []bool{false, true} {
		a := savedVPN(t, "tun", "home", true)
		o := a.vpn.network
		o.Overlay = &keenetic.Overlay{Target: "scope", Presets: []string{"radmin", "tailscale", "easytier"}, Extra: []string{}}
		if a.storeOptions(*o) != nil || a.armBoot(a.lib.Current(), a.vpn) != nil {
			t.Fatal("arm")
		}
		a = reopenVPN(t, a, "second")
		if changed {
			updated := a.networkSettings()
			updated.Overlay = nil
			if a.storeOptions(updated) != nil {
				t.Fatal("edit")
			}
		}
		called := false
		err := a.queueBoot(func(v *homeVPN) (checks, error) {
			called = true
			if v.network.Overlay == nil || v.network.Overlay.Target != "scope" || len(v.network.Overlay.Presets) != 3 {
				t.Fatal("settings lost")
			}
			return &fakeJobs{}, nil
		})
		if changed == called || (err != nil) != changed {
			t.Fatal(changed, called, err)
		}
	}
}

func TestBootRequiresSameExplicitGroupMember(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		for _, scenario := range []string{"same", "other", "legacy", "invalid", "mapping"} {
			t.Run(mode+"/"+scenario, func(t *testing.T) {
				a, _ := recoveryPanel(t, "xray")
				s := a.lib.Current()
				a.boot = &bootIdentity{"before", "bridge"}
				o := networkOptions{Mode: mode, Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}, AutoStart: true, Reconnect: true}
				if scenario == "legacy" {
					// The catalog and old marker both lack a member number.
					s.Member = 0
				}
				a.vpn = &homeVPN{subscription: s.ID, profile: s.Selected, network: &o, link: &fakeForward{}, jobs: &fakeJobs{}, reconnect: true, memberAtLaunch: s.Member}
				if a.storeOptions(o) != nil || a.armBoot(s, a.vpn) != nil {
					t.Fatal("boot fixture")
				}
				switch scenario {
				case "other":
					s.Member = 1
				case "invalid":
					s.Member = 3
				case "mapping":
					// Same provider generation, profile and ordinal, but
					// corrupted member-to-node binding in the catalog.
					m := s.Profiles[0].Members
					m[0], m[1] = m[1], m[0]
				}
				if err := a.lib.Save(a.dir); err != nil {
					t.Fatal(err)
				}
				next := reopenVPN(t, a, "after")
				defer next.Shutdown()
				called := 0
				err := next.queueBoot(func(v *homeVPN) (checks, error) {
					called++
					if scenario != "same" || next.lib.Current().Member != 2 || v.profile != s.Selected || v.network.Mode != mode {
						t.Fatal("boot changed the server or the mode")
					}
					return &fakeJobs{}, nil
				})
				if scenario == "same" {
					if err != nil || called != 1 || next.vpn == nil || next.vpn.link != nil || next.conn.core != nil ||
						!next.vpn.waitSaved || next.vpn.checkOutage || next.vpn.memberAtLaunch != 2 {
						t.Fatal("valid selection must await verification", err)
					}
					requireBootMarker(t, next, "before", nil)
					next.stop("")
				} else if err == nil || called != 0 || next.vpn != nil {
					t.Fatal("invalid boot selection was accepted")
				}
				requireNoBootMarker(t, next)
			})
		}
	}
}

func TestBootReadsPreviousActiveMarker(t *testing.T) {
	a := savedVPN(t, "tproxy", "selected", true)
	s, v := a.lib.Current(), a.vpn
	// Generate the former payload independently of the current writer.
	fields, err := json.Marshal([]any{"first", "bridge", s.ID, s.Provider, s.Selected, v.network, v.tunClient, v.clientMAC})
	if err != nil {
		t.Fatal(err)
	}
	old, err := json.Marshal(bootRecord{Boot: "first", Client: v.tunClient, MAC: v.clientMAC, Match: sha256.Sum256(fields)})
	if err != nil || os.WriteFile(a.bootPath(), old, 0600) != nil {
		t.Fatal("cannot create legacy marker", err)
	}
	next := reopenVPN(t, a, "second")
	defer next.Shutdown()
	pending := queueIsolatedBoot(t, next, &fakeJobs{})
	if pending.profile != s.Selected || pending.network.Mode != "tproxy" || pending.network.Scope != "selected" {
		t.Fatal("changed selection while reading old marker")
	}
	next.stop("")
	requireNoBootMarker(t, next)
}

func TestBootRecordRejectsStaleOrCancelledPermission(t *testing.T) {
	for _, scenario := range []string{"manual", "restart without retries", "disabled", "expired", "revoked", "other bridge", "other subscription", "other profile", "other provider", "corrupt", "missing options", "scope", "route", "opt out", "watchdog", "scheduler stopped", "cancel after failed lease"} {
		t.Run(scenario, func(t *testing.T) {
			a := savedVPN(t, "tun", "selected", scenario != "restart without retries")
			id := "second"
			switch scenario {
			case "manual":
				a.stop("")
			case "restart without retries":
				id = "first"
			case "cancel after failed lease":
				a.suspend(a.vpn, "offline")
				requireBootMarker(t, a, "first", &bootWait{})
				a.stop("")
			}
			a = reopenVPN(t, a, id)
			s := a.lib.Current()
			switch scenario {
			case "other bridge":
				a.boot.bridge = "different"
			case "other subscription":
				s.ID = subs.ID()
				a.lib.Active = s.ID
			case "other profile":
				s.Selected = s.Profiles[0].ID
			case "other provider":
				s.Provider = subs.ID()
			case "revoked":
				s.Revoked = true
			case "disabled":
				s.Disabled = true
			case "expired":
				s.Expires = time.Now().Unix() - 1
			case "corrupt":
				if os.WriteFile(a.bootPath(), []byte("{"), 0600) != nil {
					t.Fatal("tamper")
				}
			case "missing options":
				if os.Remove(filepath.Join(a.dir, "network.json")) != nil {
					t.Fatal("remove")
				}
			case "scope", "route", "opt out":
				o := a.networkSettings()
				if scenario == "scope" {
					o.Scope = "home"
					o.Clients = nil
				}
				if scenario == "route" {
					o.Routing.Mode = "provider"
				}
				if scenario == "opt out" {
					o.AutoStart = false
				}
				if a.storeOptions(o) != nil {
					t.Fatal("options")
				}
			}
			noSchedule := func(*homeVPN) (checks, error) {
				switch scenario {
				case "watchdog":
					return nil, watchdog.ErrUnavailable
				case "scheduler stopped":
					return &fakeJobs{closed: true}, nil
				}
				t.Fatal("unexpected schedule")
				return nil, nil
			}
			e := a.queueBoot(noSchedule)
			noRecord := scenario == "manual" || scenario == "restart without retries" || scenario == "cancel after failed lease"
			if (e == nil) != noRecord || a.vpn != nil || a.conn.core != nil {
				t.Fatal(scenario, e)
			}
			if _, e := os.Stat(a.bootPath()); !os.IsNotExist(e) {
				t.Fatal("marker retained")
			}
			a.boot.id = "third"
			if e := a.queueBoot(noSchedule); e != nil {
				t.Fatal("stale restore", e)
			}
		})
	}
}

func TestNetworkBootAndFailOpen(t *testing.T) {
	for _, tc := range []struct {
		mode, scope string
		reconnect   bool
	}{
		{"tun", "home", true}, {"tproxy", "selected", true}, {"tun", "client", false}, {"tproxy", "client", true},
	} {
		t.Run(tc.mode+"-"+tc.scope, func(t *testing.T) {
			a := reopenVPN(t, savedVPN(t, tc.mode, tc.scope, tc.reconnect), "second")
			a.mu.Lock()
			defer a.mu.Unlock()
			j := &fakeJobs{}
			if e := a.queueBoot(func(*homeVPN) (checks, error) { return j, nil }); e != nil {
				t.Fatal(e)
			}
			v := a.vpn
			s := a.lib.Current()
			if v == nil || v.link != nil || v.profile != s.Selected || !v.booting || a.connectionState()["route"] != "DIRECT" {
				t.Fatal("boot preflight")
			}
			if tc.scope == "client" && (v.tunClient.String() != "192.168.9.11" || v.clientMAC != "02:00:00:00:00:11") {
				t.Fatal("client retargeted")
			}
			if tc.scope == "selected" && (len(v.network.Clients) != 1 || v.network.Clients[0] != "02:00:00:00:00:31") {
				t.Fatal("wrong selection")
			}
			ctx := context.Background()
			online := false
			v.direct = func(context.Context) bool { return online }
			fetched, opened, captured, bindings := 0, 0, 0, 0
			a.bindRetry = func(_ context.Context, current *homeVPN) error {
				bindings++
				if current != v || tc.scope != "client" || !online || fetched != 0 ||
					v.tunClient.String() != "192.168.9.11" || v.clientMAC != "02:00:00:00:00:11" {
					t.Fatal("device confirmation out of order or retargeted")
				}
				return nil
			}
			a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
				fetched++
				if tc.reconnect {
					requireCatalogReservation(t, a, 0, 0, 1)
				} else {
					requireNoBootMarker(t, a)
				}
				if !online || tc.scope == "client" && bindings != 1 {
					t.Fatal("provider contacted before WAN or client confirmation")
				}
				fresh, err := subs.Parse([]byte(exampleData))
				if err != nil {
					t.Fatal(err)
				}
				fresh.Kind, fresh.Format, fresh.Source = "url", "Xray JSON", src
				fresh.Profiles = fresh.Profiles[1:]
				return fresh, nil
			}
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			a.openNetwork = func(_ context.Context, sub *subs.Subscription, o networkOptions, _ string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
				opened++
				requireNoBootMarker(t, a)
				if fetched != 1 || sub.ID != v.subscription || o.Mode != tc.mode || o.Scope != tc.scope || o.Routing.Mode != "ru" || short || p.ID != v.profile || len(nodes) == 0 || p.Pinned == "" || p.Pinned != nodes[p.Members[0]].Name || nodes[p.Members[0]].Host != "north.invalid" {
					t.Fatal("restored different policy")
				}
				return core, ok204(10), p.Pinned, nil
			}
			link := &fakeForward{}
			v.capture = func(context.Context) (forwarding, error) {
				captured++
				if !online || opened != 1 || !j.Alive() {
					t.Fatal("premature capture")
				}
				return link, nil
			}
			if tc.reconnect {
				a.checkHome(ctx, v, false)
				if fetched != 0 || captured != 0 || bindings != 0 || a.vpn != v || !v.retryAt.After(time.Now()) || !v.waitSaved {
					t.Fatal("WAN down")
				}
				requireBootMarker(t, a, "first", nil)
			} else {
				requireNoBootMarker(t, a)
			}
			online = true
			v.retryAt = time.Time{}
			a.checkHome(ctx, v, false)
			if !a.active() || captured != 1 || v.booting || a.connectionState()["confirmed"] != true {
				t.Fatal("restore failed", a.conn.message, s.Notice)
			}
			requireBootMarker(t, a, "second", nil)
			a.checkHome(ctx, v, false)
			if link.count != 1 || fetched != 1 {
				t.Fatal("renewal")
			}
			core.valid = false
			a.checkHome(ctx, v, false)
			if !link.closed || core.Alive() || a.active() || j.closed == tc.reconnect || (a.vpn != nil) != tc.reconnect {
				t.Fatal("fail-open or retry choice")
			}
			if tc.reconnect {
				requireBootMarker(t, a, "second", &bootWait{Failures: 1})
			} else {
				requireNoBootMarker(t, a)
			}
			a.stop("")
			requireNoBootMarker(t, a)
			if !j.closed {
				t.Fatal("watchdog leaked")
			}
		})
	}
}

func TestRetryPersistsSubscriptionChanges(t *testing.T) {
	a := reopenVPN(t, savedVPN(t, "tun", "home", true), "second")
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.stop("")
	if err := a.queueBoot(func(*homeVPN) (checks, error) { return &fakeJobs{}, nil }); err != nil {
		t.Fatal(err)
	}
	v := a.vpn
	v.direct = func(context.Context) bool { return true }
	v.capture = func(context.Context) (forwarding, error) { return &fakeForward{}, nil }
	unavailable := true
	var expires, used int64
	a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
		if unavailable {
			return subs.Subscription{}, subs.ErrNetwork
		}
		fresh, err := subs.Parse([]byte(exampleData))
		if err != nil {
			t.Fatal(err)
		}
		fresh.Kind, fresh.Format, fresh.Source = "url", "Xray JSON", src
		fresh.Profiles = fresh.Profiles[1:]
		fresh.Expires, fresh.Used = expires, used
		return fresh, nil
	}
	a.openNetwork = func(_ context.Context, _ *subs.Subscription, _ networkOptions, _ string, _ bool, p subs.Profile, _ []subs.Node) (probe.Session, probe.Result, string, error) {
		return &fakeGateway{make(chan struct{}), true, "PROXY"}, ok204(10), p.Pinned, nil
	}
	retry := func() string {
		t.Helper()
		if v.link != nil {
			a.suspend(v, "test")
		}
		v.retryAt = time.Time{}
		a.checkHome(t.Context(), v, false)
		if a.vpn != v || a.active() == unavailable {
			t.Fatal("unexpected session state")
		}
		disk, err := subs.Open(a.dir)
		if err != nil {
			t.Fatal(err)
		}
		got := disk.Current()
		if got == nil || got.Expires != expires || (got.Access == "unknown") != unavailable ||
			(got.Notice != "") != unavailable || got.Selected != v.profile || got.ID != v.subscription {
			t.Fatal("provider status, expiry or selected profile not preserved across reload")
		}
		return disk.Revision
	}
	failed := retry()
	if retry() != failed {
		t.Fatal("identical transport error rewrote subscription")
	}
	unavailable = false
	retry() // Clear the old error even when the expiry is unchanged.
	expires = time.Now().Add(24 * time.Hour).Unix()
	renewed := retry()
	used++
	if retry() != renewed || a.lib.Current().Used != used {
		t.Fatal("traffic-only change should stay in memory")
	}
}

func TestBootStopAndProviderFailure(t *testing.T) {
	for _, scenario := range []string{"cancel", "denied", "direct", "lost cron", "lost device"} {
		t.Run(scenario, func(t *testing.T) {
			a := reopenVPN(t, savedVPN(t, "tun", "home", true), "second")
			j := &fakeJobs{}
			if e := a.queueBoot(func(*homeVPN) (checks, error) { return j, nil }); e != nil {
				t.Fatal(e)
			}
			v := a.vpn
			if scenario == "cancel" {
				a.stop("")
			}
			if scenario == "lost cron" {
				j.Close()
			}
			v.direct = func(context.Context) bool { return true }
			v.capture = func(context.Context) (forwarding, error) { t.Fatal("capture on failure"); return nil, nil }
			a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
				if scenario == "denied" {
					return subs.Subscription{}, subs.ErrDenied
				}
				if scenario != "direct" {
					t.Fatal("unexpected fetch")
				}
				f, _ := subs.Parse([]byte(exampleData))
				f.Kind, f.Format, f.Source = "url", "Xray JSON", src
				f.Profiles = f.Profiles[1:]
				return f, nil
			}
			core := &fakeGateway{make(chan struct{}), true, "DIRECT"}
			a.openNetwork = func(_ context.Context, _ *subs.Subscription, _ networkOptions, _ string, _ bool, p subs.Profile, _ []subs.Node) (probe.Session, probe.Result, string, error) {
				return core, ok204(10), p.Pinned, nil
			}
			if scenario == "lost device" {
				v.capture = nil
				a.bindRetry = func(context.Context, *homeVPN) error { return keenetic.ErrConflict }
			}
			a.checkHome(context.Background(), v, false)
			if a.conn.core != nil || v.link != nil {
				t.Fatal("active")
			}
			if scenario == "direct" {
				if core.Alive() || a.vpn != v {
					t.Fatal("direct response accepted")
				}
				a.stop("")
			}
			if scenario == "lost cron" {
				if a.vpn != v || !v.scheduleLost || !v.waitSaved || !j.closed || a.connectionState()["confirmed"] != false {
					t.Fatal("lost cron must pause a saved wait without a gateway")
				}
				requireBootMarker(t, a, "first", nil)
				a.stop("")
			}
			if a.vpn != nil || !j.closed {
				t.Fatal("retry survived stop")
			}
			requireNoBootMarker(t, a)
		})
	}
}

func TestRefuseToArmWithoutLiveProtection(t *testing.T) {
	a := savedVPN(t, "tun", "home", true)
	a.vpn.jobs.Close()
	if !errors.Is(a.armBoot(a.lib.Current(), a.vpn), errBoot) {
		t.Fatal("armed without watchdog")
	}
	a.stop("")
}

type failedRenewal struct {
	fakeForward
	reason error
}

func (f *failedRenewal) Renew() error { return f.reason }

func TestRenewFailureRequiresCleanReconnect(t *testing.T) {
	for _, cause := range []error{keenetic.ErrConflict, keenetic.ErrLeaseWrite, errors.New("interrupted"), keenetic.ErrCleanup} {
		a := savedVPN(t, "tun", "home", true)
		v := a.vpn
		link := &failedRenewal{reason: cause}
		v.link = link
		v.direct = func(context.Context) bool { return true }
		core := &fakeGateway{make(chan struct{}), true, "PROXY"}
		a.conn = connection{core: core}
		a.checkHome(context.Background(), v, false)
		if !link.closed || core.Alive() || a.active() {
			t.Fatal("failed lease retained")
		}
		if cause == keenetic.ErrCleanup {
			requireNoBootMarker(t, a)
			if a.vpn != nil || v.jobs.Alive() {
				t.Fatal("unsafe retry")
			}
		} else if a.vpn != v || v.link != nil || v.retryAt.IsZero() || !v.jobs.Alive() {
			t.Fatal("reconnect lost", cause)
		} else {
			requireBootMarker(t, a, "first", &bootWait{})
		}
		a.stop("")
		requireNoBootMarker(t, a)
	}
}
