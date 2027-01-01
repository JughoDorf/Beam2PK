package web

import (
	"context"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

// Opt-in only. Exercise the real session lifecycle with a fake provider,
// gateways and packet gates. No listener, device, cron or OS route is used.
func TestRouterRecoverySoak(t *testing.T) {
	if os.Getenv("BEAM2PK_SOAK") != "1" {
		t.Skip("explicit recovery soak only")
	}
	for _, engine := range []string{"mihomo", "xray"} {
		for _, mode := range []string{"tun", "tproxy"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				runRecoverySoak(t, engine, mode, probe.RouteOptions{Mode: "ru"})
			})
		}
	}
}

// Both samples contain a second working destination. Reordering the
// provider's response must never change the selected endpoint on retry.
func recoveryPanel(t *testing.T, engine string) (*app, string) {
	t.Helper()
	const alt = "vless://11111111-2222-4333-8444-555555555555@west.invalid:443?security=tls#B"
	initial, reordered := alt+"\n"+testURI, testURI+"\n"+alt
	profile, member, expected := 1, 0, "unit.invalid"
	if engine == "xray" {
		initial = `[{"remarks":"group","outbounds":[{` + outbound + west + "," + north + `]} }]}]`
		reordered = `[{"remarks":"group","outbounds":[{` + outbound + north + "," + west + `]} }]}]`
		profile, member, expected = 0, 2, "north.invalid"
	} else if engine != "mihomo" {
		t.Fatal("unknown fixture")
	}
	a := &app{dir: t.TempDir(), trial: &keenetic.Trial{}}
	a.trial.UseProfiles()
	s, err := subs.Parse([]byte(initial))
	if err != nil || len(s.Nodes) != 2 || len(s.Profiles) <= profile || s.Selected != "" {
		t.Fatal("recovery fixture", err)
	}
	s.ID, s.Kind, s.Source.URL = subs.ID(), "url", "https://provider.invalid/unit"
	a.policy(&s)
	if s.NativeXray != (engine == "xray") {
		t.Fatal("wrong engine")
	}
	if err := s.Stage(a.dir); err != nil {
		t.Fatal(err)
	}
	a.lib = subs.Library{Active: s.ID, Items: []subs.Subscription{s}}
	if _, _, err := a.apply(t.Context(), &a.lib, command{Action: "select", ID: s.Profiles[profile].ID, Member: member}); err != nil {
		t.Fatal(err)
	}
	if err := a.lib.Save(a.dir); err != nil {
		t.Fatal(err)
	}
	a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
		fresh, err := subs.Parse([]byte(reordered))
		fresh.Kind, fresh.Source = "url", src
		return fresh, err
	}
	return a, expected
}

// The provider can reorder members. Compare the pinned exit in the fresh
// profile by name and destination, never by its ordinal in the old catalog.
func recoveryExitMatches(p subs.Profile, nodes []subs.Node, host string) bool {
	if p.Pinned == "" {
		return false
	}
	found := false
	for _, index := range p.Members {
		if index < 0 || index >= len(nodes) {
			return false
		}
		if n := nodes[index]; n.Name == p.Pinned {
			if found || n.Host != host || n.Port != 443 {
				return false
			}
			found = true
		}
	}
	return found
}

func TestSmartRecoverySoak(t *testing.T) {
	if os.Getenv("BEAM2PK_SOAK") != "1" {
		t.Skip("manual smart soak only")
	}
	for _, engine := range []string{"xray", "mihomo"} {
		for _, mode := range []string{"tun", "tproxy"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				runRecoverySoak(t, engine, mode, probe.RouteOptions{Mode: "smart", Presets: []string{"steam", "youtube"}, VPN: []string{"api.example.org"}})
			})
		}
	}
}
func runRecoverySoak(t *testing.T, engine, mode string, policy probe.RouteOptions) {
	const client = "02:00:00:00:00:31"
	a, expected := recoveryPanel(t, engine)
	defer a.Shutdown()
	s := a.lib.Current()
	selected, member := s.Selected, s.Member
	var core *fakeGateway
	var link *fakeForward
	var wan atomic.Bool
	wan.Store(true)
	jobs := &fakeJobs{}
	opens, captures := 0, 0
	v := &homeVPN{
		network: &networkOptions{Mode: mode, Scope: "selected", Clients: []string{client}, Routing: policy, Reconnect: true},
		jobs:    jobs, profile: selected, subscription: s.ID, reconnect: true, memberAtLaunch: member,
		direct: func(context.Context) bool { return wan.Load() },
		capture: func(context.Context) (forwarding, error) {
			if link != nil && link.Valid() || !wan.Load() || !jobs.Alive() || core == nil || !core.Alive() || a.conn.core != core {
				t.Fatal("overlapping or unverified interception")
			}
			captures++
			link = &fakeForward{}
			return link, nil
		},
	}
	a.openNetwork = func(_ context.Context, sub *subs.Subscription, o networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
		if !recoveryExitMatches(p, nodes, expected) || exclude != "" || sub.Member != member {
			t.Fatal("manual server changed on retry")
		}
		if short || sub.NativeXray != (engine == "xray") || p.ID != selected || o.Mode != mode || o.Scope != "selected" ||
			len(o.Clients) != 1 || o.Clients[0] != client || o.Routing.Mode != policy.Mode || core != nil && core.Alive() {
			t.Fatal("gateway selection or ownership changed")
		}
		if policy.Mode == "smart" && (len(o.Routing.Presets) != 2 || o.Routing.Presets[0] != "steam" || o.Routing.Presets[1] != "youtube" || len(o.Routing.VPN) != 1 || o.Routing.VPN[0] != "api.example.org") {
			t.Fatal("lost smart policy")
		}
		opens++
		core = &fakeGateway{make(chan struct{}), true, "PROXY"}
		return core, ok204(10), p.Pinned, nil
	}
	ctx := t.Context()
	locked := func(fn func()) {
		a.mu.Lock()
		defer a.mu.Unlock()
		fn()
	}
	locked(func() {
		if _, _, err := a.connectNetwork(ctx, s, v, false); err != nil {
			t.Fatal(err)
		}
	})
	var base, current runtime.MemStats
	var baseline int
	started := time.Now()
	const cycles = 2048
	for i := 1; i <= cycles; i++ {
		locked(func() {
			// Four successful renewals reset failure backoff.
			for j := 0; j < 4; j++ {
				a.checkHome(ctx, v, false)
			}
			if a.vpn != v || v.link != link || !link.Valid() || !core.Alive() || v.failures != 0 || v.waits != 0 || s.Selected != selected || s.Member != member {
				t.Fatal("unstable session", i)
			}
			switch i % 4 {
			case 0:
				core.Stop()
			case 1:
				core.valid = false
			case 2:
				wan.Store(false)
			case 3:
				core.path = "DIRECT"
			}
			a.checkHome(ctx, v, false)
			if a.vpn != v || v.link != nil || link.Valid() || core.Alive() || a.conn.core != nil ||
				!v.retryAt.After(time.Now()) || a.connectionState()["route"] != "DIRECT" {
				t.Fatal("fail-open failed", i)
			}
			a.checkHome(ctx, v, false)
			if opens != i || captures != i {
				t.Fatal("retried before deadline", i)
			}
			if !wan.Load() {
				v.retryAt = time.Time{}
				a.checkHome(ctx, v, false)
				if opens != i || captures != i || v.link != nil {
					t.Fatal("attempt while offline", i)
				}
				wan.Store(true)
			}
			// Advance only the simulated due time. Production backoff is intact.
			v.retryAt = time.Time{}
			a.checkHome(ctx, v, false)
			if opens != i+1 || captures != i+1 || v.recoveries != i || a.connectionState()["route"] != "PROXY" || len(a.history) > 16 {
				t.Fatal("failed to restore exactly once", i)
			}
		})
		// Let completion callbacks observe the replacement outside a.mu.
		runtime.Gosched()
		if i == 128 || i%512 == 0 {
			runtime.GC()
			runtime.ReadMemStats(&current)
			n := runtime.NumGoroutine()
			t.Logf("mock cycles=%d elapsed=%s heap_bytes=%d objects=%d goroutines=%d", i, time.Since(started), current.HeapAlloc, current.HeapObjects, n)
			if i == 128 {
				base, baseline = current, n
			} else {
				t.Logf("mock allocated_bytes_per_cycle=%d gc_since_baseline=%d", (current.TotalAlloc-base.TotalAlloc)/uint64(i-128), current.NumGC-base.NumGC)
				if n > baseline+8 || current.HeapAlloc > base.HeapAlloc+(4<<20) {
					t.Fatal("possible retained sessions, inspect heap and goroutines")
				}
			}
		}
	}
	locked(func() {
		a.stop("")
		v.retryAt = time.Time{}
		a.checkHome(ctx, v, false)
		if opens != cycles+1 || captures != cycles+1 || core.Alive() || link.Valid() || jobs.Alive() || a.vpn != nil || a.conn.core != nil {
			t.Fatal("resources retained after stop")
		}
	})
}
