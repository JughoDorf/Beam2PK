package web

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

const testURI = "vless://11111111-2222-4333-8444-555555555555@unit.invalid:443?security=tls#A"

func mihomoFixture(t *testing.T, body string, url bool) *app {
	t.Helper()
	a, err := NewWithPort(t.TempDir(), DefaultProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	tr := &keenetic.Trial{}
	tr.UseProfiles()
	if e := a.EnableTrial(tr); e != nil {
		t.Fatal(e)
	}
	if _, _, e := a.apply(t.Context(), &a.lib, command{Action: "import", Text: body}); e != nil {
		t.Fatal(e)
	}
	s := a.lib.Current()
	if s.Selected != "" || s.Member != 0 || len(s.Profiles) != 1 {
		t.Fatal("expected a single unselected profile")
	}
	if _, _, err := a.apply(t.Context(), &a.lib, command{Action: "select", ID: s.Profiles[0].ID}); err != nil {
		t.Fatal(err)
	}
	if url {
		s.Kind = "url"
		s.Source = subs.Source{URL: "https://provider.invalid/sub"}
		a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
			item, err := subs.Parse([]byte(body))
			item.Kind, item.Source = "url", src
			return item, err
		}
		a.policy(s)
	}
	if s.NativeXray || !a.canTestTUN(s, s.Selected) {
		t.Fatal("Mihomo selection", s.Format)
	}
	return a
}

func TestMihomoSupportedProfiles(t *testing.T) {
	padded := base64.StdEncoding.EncodeToString([]byte(testURI + "A"))
	for label, body := range map[string]string{
		"link":       testURI,
		"bom":        "\ufeff" + testURI + "\r\n",
		"standard":   padded,
		"wrapped":    padded[:32] + "\r\n" + padded[32:],
		"encoded":    base64.RawURLEncoding.EncodeToString([]byte(testURI)),
		"url-padded": base64.URLEncoding.EncodeToString([]byte(testURI + "A🇪🇪")),
		"json":       `["` + testURI + `"]`,
		"yaml": `proxies:
  - {name: A, type: vless, server: unit.invalid, port: 443, uuid: 11111111-2222-4333-8444-555555555555, tls: true, network: tcp}
tun: {enable: true, auto-route: true}`,
	} {
		t.Run(label, func(t *testing.T) {
			for _, url := range []bool{false, true} {
				a := mihomoFixture(t, body, url)
				s := a.lib.Current()
				for _, mode := range []string{"tun", "tproxy"} {
					for _, scope := range []string{"client", "selected", "home"} {
						o := networkOptions{Mode: mode, Scope: scope, Routing: probe.RouteOptions{Mode: "ru"}}
						if scope == "selected" {
							o.Clients = []string{"02:00:00:00:00:11"}
						}
						if e := o.validate(); e != nil {
							t.Fatal(e)
						}
						a.openNetwork = func(ctx context.Context, sub *subs.Subscription, got networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
							if short || got.Mode != mode || got.Scope != scope || p.ID != s.Selected || sub.NativeXray || exclude != "" {
								t.Fatal("wrong session")
							}
							return a.mihomoExit(ctx, sub, p, nodes, exclude, func(ctx context.Context, n subs.Node) (probe.Session, probe.Result, error) {
								if !n.UDP || n.Host != "unit.invalid" {
									t.Fatal("wrong node")
								}
								return &fakeGateway{make(chan struct{}), true, "PROXY"}, ok204(22), nil
							})
						}
						active, res, name, e := a.prepareNetwork(t.Context(), s, o, "", false)
						if e != nil || active == nil || name == "" || !res.Accessible() {
							t.Fatal(mode, scope, e)
						}
						active.Stop()
					}
				}
				a.trial = keenetic.Local()
				if a.canTestTUN(s, s.Selected) {
					t.Fatal("diagnostics cannot intercept")
				}
			}
		})
	}
}

func TestIncompleteLaunchReleasesCore(t *testing.T) {
	a := mihomoFixture(t, testURI, true)
	s := a.lib.Current()
	o := networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}}
	for _, partial := range []bool{false, true} {
		core := &fakeGateway{make(chan struct{}), true, "PROXY"}
		a.openNetwork = func(context.Context, *subs.Subscription, networkOptions, string, bool, subs.Profile, []subs.Node) (probe.Session, probe.Result, string, error) {
			if partial {
				return core, probe.Result{}, "", probe.ErrMemory
			}
			return nil, probe.Result{}, "", nil
		}
		session, _, _, err := a.prepareNetwork(t.Context(), s, o, "", false)
		if session != nil || partial && (core.Alive() || !errors.Is(err, probe.ErrMemory)) || !partial && !errors.Is(err, errGatewayUnavailable) {
			t.Fatal("incomplete launch", partial, err)
		}
	}
}

func TestMihomoProtectionAndRetry(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		t.Run(mode, func(t *testing.T) {
			a := mihomoFixture(t, testURI, true)
			a.mu.Lock()
			defer a.mu.Unlock()
			defer a.stop("")
			s := a.lib.Current()
			var link *fakeForward
			// A failed VPN check can return while the independent WAN
			// probe is still finishing in its request goroutine.
			var wan atomic.Bool
			wan.Store(true)
			v := &homeVPN{subscription: s.ID, profile: s.Selected, jobs: &fakeJobs{}, reconnect: true,
				network: &networkOptions{Mode: mode, Scope: "selected", Clients: []string{"02:00:00:00:00:11"}, Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: true},
				direct:  func(context.Context) bool { return wan.Load() },
				capture: func(context.Context) (forwarding, error) {
					if !wan.Load() || a.conn.core == nil || link != nil && !link.closed {
						t.Fatal("unsafe activation")
					}
					link = &fakeForward{}
					return link, nil
				}}
			var core *fakeGateway
			flip := true
			a.openNetwork = func(ctx context.Context, sub *subs.Subscription, o networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
				if sub.NativeXray || o.Mode != mode || o.Scope != "selected" || len(o.Clients) != 1 || o.Clients[0] != "02:00:00:00:00:11" || short || p.ID != v.profile {
					t.Fatal("scope changed")
				}
				core = &fakeGateway{make(chan struct{}), true, "PROXY"}
				if flip {
					// The returned 204 describes the launcher's completed preflight.
					// The live route has changed by the time the gate is checked.
					core.path = "DIRECT"
					return core, ok204(21), p.Pinned, nil
				}
				return core, ok204(22), p.Pinned, nil
			}
			if _, _, e := a.connectNetwork(t.Context(), s, v, false); !errors.Is(e, errGatewayDirect) || link != nil || core.Alive() {
				t.Fatal("DIRECT activated", e)
			}
			flip = false
			if _, _, e := a.connectNetwork(t.Context(), s, v, false); e != nil || a.vpn != v || link == nil {
				t.Fatal("activation", e)
			}
			for i, failure := range []string{"direct", "wan", "probe", "exit"} {
				switch failure {
				case "direct":
					core.path = "DIRECT"
				case "wan":
					wan.Store(false)
				case "probe":
					core.valid = false
				case "exit":
					core.Stop()
				}
				old := link
				a.checkHome(t.Context(), v, false)
				if old != link || !link.closed || v.link != nil || core.Alive() || v.retryAt.IsZero() || a.connectionState()["route"] != "DIRECT" {
					t.Fatal("failed to release", failure)
				}
				d := a.diagnostics()
				recovery, ok := d["recovery"].(obj)
				if !ok || recovery["retryAt"] != v.retryAt.Unix() || d["running"] != false {
					t.Fatal("missing recovery snapshot")
				}
				stability := d["stability"].(obj)
				if stability["interruptions"] != i+1 || stability["recoveries"] != i {
					t.Fatal("wrong number of interruptions")
				}
				v.interruptedAt = time.Now().Add(-10 * time.Second)
				a.checkHome(t.Context(), v, false)
				if v.recoveries != i || v.link != nil {
					t.Fatal("counted an idle tick as recovery")
				}
				wan.Store(true)
				v.retryAt = time.Time{}
				a.retryHome(t.Context(), v)
				if a.vpn != v || link == old || link.closed || !core.Alive() || a.connectionState()["route"] != "PROXY" {
					t.Fatal("retry", failure, a.conn.message)
				}
				if v.recoveries != i+1 || !v.interruptedAt.IsZero() || v.directTime < time.Duration(i+1)*10*time.Second {
					t.Fatal("recovery totals", v.recoveries, v.directTime)
				}
			}
		})
	}
}

// Model a successful, forced VLESS request racing a fallback in AUTO_OUT.
type fallbackDuringCheck struct {
	*fakeGateway
	probes, routes int
}

func (g *fallbackDuringCheck) CheckHealth(ctx context.Context) probe.Result {
	g.probes++
	g.path = "DIRECT"
	return g.fakeGateway.CheckHealth(ctx)
}

func (g *fallbackDuringCheck) Path(ctx context.Context) (string, error) {
	g.routes++
	return g.fakeGateway.Path(ctx)
}

func TestMihomoFallbackDuringCheckNeverRenews(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		for _, repair := range []bool{false, true} {
			a := mihomoFixture(t, testURI, true)
			s := a.lib.Current()
			core := &fallbackDuringCheck{fakeGateway: &fakeGateway{make(chan struct{}), true, "PROXY"}}
			link := &fakeForward{}
			v := &homeVPN{link: link, jobs: &fakeJobs{}, reconnect: true, profile: s.Selected, subscription: s.ID,
				network: &networkOptions{Mode: mode, Scope: "home", Reconnect: true},
				direct:  func(context.Context) bool { return true },
				capture: func(context.Context) (forwarding, error) {
					t.Fatal("DIRECT traffic intercepted")
					return nil, nil
				}}
			a.vpn, a.conn = v, connection{core: core, best: "selected"}
			if repair {
				err := a.restoreForwarding(t.Context(), v, s, core)
				if !errors.Is(err, errGatewayDirect) {
					t.Fatal("unexpected repair result", mode, err)
				}
			} else {
				a.checkHome(t.Context(), v, false)
				if a.vpn != v || v.link != nil || v.retryAt.IsZero() || core.Alive() || v.failedExit != "selected" {
					t.Fatal("DIRECT reported as healthy", mode)
				}
			}
			if !link.closed || link.count != 0 || core.routes != 1 || core.probes != 1 {
				t.Fatal("lease extended or extra probes", mode, repair)
			}
			a.stop("")
		}
	}
}

func TestMihomoGroupStaysWithinProfile(t *testing.T) {
	a := mihomoFixture(t, testURI, false)
	s := a.lib.Current()
	p := subs.Profile{ID: s.Selected, Members: []int{1, 2}}
	nodes := []subs.Node{{Name: "other", UDP: true}, {Name: "first", UDP: true}, {Name: "second", UDP: true}}
	for _, tc := range []struct {
		member  int
		exclude string
		want    error
		calls   int
	}{
		{0, "", errMember, 0},
		{1, "", probe.ErrAccess, 1},
		{1, "first", errMember, 0},
		{2, "", nil, 1},
	} {
		s.Member = tc.member
		var core *fakeGateway
		count := 0
		handle, _, name, err := a.mihomoExit(t.Context(), s, p, nodes, tc.exclude, func(ctx context.Context, n subs.Node) (probe.Session, probe.Result, error) {
			count++
			if tc.member == 0 || n.Name != nodes[p.Members[tc.member-1]].Name || count > 1 {
				t.Fatal("changed the selected exit")
			}
			core = &fakeGateway{make(chan struct{}), true, "PROXY"}
			if n.Name == "first" {
				return core, probe.Result{}, probe.ErrAccess
			}
			return core, ok204(21), nil
		})
		if err != tc.want || count != tc.calls || s.Member != tc.member {
			t.Fatal("wrong selection", name, count, err)
		}
		if err != nil {
			if handle != nil || core != nil && core.Alive() {
				t.Fatal("failed exit was left running")
			}
			continue
		}
		if handle == nil || name != "second" {
			t.Fatal("missing selected exit")
		}
		handle.Stop()
	}
}

func TestMihomoResumeSettings(t *testing.T) {
	a := mihomoFixture(t, testURI, false)
	s := a.lib.Current()
	a.boot = &bootIdentity{"before", "bridge"}
	o := networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "services", Presets: []string{"youtube"}}, Reconnect: true, AutoStart: true}
	if (networkOptions{Routing: probe.RouteOptions{Mode: "provider"}}).compatible(s) {
		t.Fatal("provider route for URI")
	}
	v := &homeVPN{network: &o, subscription: s.ID, profile: s.Selected, jobs: &fakeJobs{}, link: &fakeForward{}, reconnect: true, memberAtLaunch: s.Member}
	a.vpn = v
	if a.lib.Save(a.dir) != nil || a.storeOptions(o) != nil || a.armBoot(s, v) != nil {
		t.Fatal("store")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "network.json")); !os.IsNotExist(err) {
		t.Fatal("overwrote Xray options")
	}
	next := reopenVPN(t, a, "after")
	if e := next.queueBoot(func(*homeVPN) (checks, error) { return &fakeJobs{}, nil }); e != nil {
		t.Fatal(e)
	}
	defer next.stop("")
	if next.vpn == nil || next.vpn.link != nil || next.vpn.network.Mode != "tun" || next.vpn.network.Routing.Mode != "services" ||
		next.vpn.network.Scope != "home" || !next.vpn.waitSaved || next.vpn.checkOutage || next.connectionState()["route"] != "DIRECT" {
		t.Fatal("must recheck before capture")
	}
	requireBootMarker(t, next, "before", nil)
	next.vpn.direct = func(context.Context) bool { return false }
	next.checkHome(t.Context(), next.vpn, false)
	if next.vpn == nil || next.vpn.wanWait.since.IsZero() || next.vpn.failures != 0 || next.vpn.waits != 0 {
		t.Fatal("offline boot did not retain the selected Mihomo policy")
	}
	requireBootMarker(t, next, "before", nil)
	next.stop("")
	requireNoBootMarker(t, next)
}
