package web

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"beam2pk/internal/watchdog"
)

func savedVPN(t *testing.T, mode, scope string, reconnect bool) *app {
	t.Helper()
	a := autoFixture(t)
	a.boot = &bootIdentity{"first", "bridge"}
	s := a.lib.Current()
	s.Kind, s.Format, s.NativeXray, s.ProviderRules = "url", "Xray JSON", true, true
	s.Source.URL = "https://provider.invalid/private-subscription"
	s.Source.HWID = "private-device-id"
	o := networkOptions{Mode: mode, Scope: scope, Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: reconnect, AutoStart: true}
	v := &homeVPN{jobs: &fakeJobs{}, link: &fakeForward{}, subscription: s.ID, profile: s.Selected, network: &o, reconnect: reconnect}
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
	raw, e := os.ReadFile(a.bootPath())
	if e != nil || bytes.Contains(raw, []byte("private-")) || bytes.Contains(raw, []byte(s.ID)) {
		t.Fatal("unsafe marker")
	}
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
	next.boot = &bootIdentity{id, "bridge"}
	return next
}

func TestBootRecordRequiresSameSelectionAndNewBoot(t *testing.T) {
	for _, scenario := range []string{"manual", "restart", "disabled", "expired", "revoked", "other bridge", "other subscription", "other profile", "other provider", "corrupt", "missing options", "scope", "route", "opt out", "watchdog", "scheduler stopped", "failed lease"} {
		t.Run(scenario, func(t *testing.T) {
			a := savedVPN(t, "tun", "selected", true)
			id := "second"
			switch scenario {
			case "manual":
				a.stop("")
			case "restart":
				id = "first"
			case "failed lease":
				a.suspend(a.vpn, "offline")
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
			noRecord := scenario == "manual" || scenario == "restart" || scenario == "failed lease"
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
		{"tun", "home", true}, {"tproxy", "selected", true}, {"tun", "client", false},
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
			fetched, opened, captured := 0, 0, 0
			a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
				fetched++
				fresh, err := subs.Parse([]byte(exampleData))
				if err != nil {
					t.Fatal(err)
				}
				fresh.Profiles = fresh.Profiles[1:]
				for i := range fresh.Profiles {
					fresh.Profiles[i].XrayJSON = []byte("{}")
				}
				return fresh, nil
			}
			core := &fakeGateway{make(chan struct{}), true, "PROXY"}
			a.openNetwork = func(_ context.Context, sub *subs.Subscription, o networkOptions, _ string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
				opened++
				if fetched != 1 || sub.ID != v.subscription || o.Mode != tc.mode || o.Scope != tc.scope || o.Routing.Mode != "ru" || short || p.ID != v.profile || len(nodes) == 0 {
					t.Fatal("restored different policy")
				}
				return core, ok204(10), "test", nil
			}
			link := &fakeForward{}
			v.capture = func(context.Context) (forwarding, error) {
				captured++
				if !online || opened != 1 || !j.Alive() {
					t.Fatal("premature capture")
				}
				return link, nil
			}
			a.checkHome(ctx, v, false)
			if fetched != 0 || captured != 0 || a.vpn != v || !v.retryAt.After(time.Now()) {
				t.Fatal("WAN down")
			}
			online = true
			v.retryAt = time.Time{}
			a.checkHome(ctx, v, false)
			if !a.active() || captured != 1 || v.booting || a.connectionState()["confirmed"] != true {
				t.Fatal("restore failed", a.conn.message, s.Notice)
			}
			if _, e := os.Stat(a.bootPath()); e != nil {
				t.Fatal("next boot not armed")
			}
			a.checkHome(ctx, v, false)
			if link.count != 1 || fetched != 1 {
				t.Fatal("renewal")
			}
			core.valid = false
			a.checkHome(ctx, v, false)
			if !link.closed || core.Alive() || a.active() || j.closed == tc.reconnect || (a.vpn != nil) != tc.reconnect {
				t.Fatal("fail-open or retry choice")
			}
			if _, e := os.Stat(a.bootPath()); !os.IsNotExist(e) {
				t.Fatal("inactive record")
			}
			a.stop("")
			if !j.closed {
				t.Fatal("watchdog leaked")
			}
		})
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
			a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
				if scenario == "denied" {
					return subs.Subscription{}, subs.ErrDenied
				}
				if scenario != "direct" {
					t.Fatal("unexpected fetch")
				}
				f, _ := subs.Parse([]byte(exampleData))
				f.Profiles = f.Profiles[1:]
				for i := range f.Profiles {
					f.Profiles[i].XrayJSON = []byte("{}")
				}
				return f, nil
			}
			core := &fakeGateway{make(chan struct{}), true, "DIRECT"}
			a.openNetwork = func(context.Context, *subs.Subscription, networkOptions, string, bool, subs.Profile, []subs.Node) (probe.Session, probe.Result, string, error) {
				return core, ok204(10), "test", nil
			}
			if scenario == "lost device" {
				v.capture = nil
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
			if a.vpn != nil || !j.closed {
				t.Fatal("retry survived stop")
			}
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
		if _, err := os.Stat(a.bootPath()); !os.IsNotExist(err) {
			t.Fatal("inactive session armed")
		}
		if cause == keenetic.ErrCleanup {
			if a.vpn != nil || v.jobs.Alive() {
				t.Fatal("unsafe retry")
			}
		} else if a.vpn != v || v.link != nil || v.retryAt.IsZero() || !v.jobs.Alive() {
			t.Fatal("reconnect lost", cause)
		}
		a.stop("")
	}
}
