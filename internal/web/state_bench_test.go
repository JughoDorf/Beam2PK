package web

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

// Measure only the Go control path of a healthy watchdog callback. No
// transport, firewall or external process is part of this benchmark.
func BenchmarkWatchdogRenewal(b *testing.B) {
	dir := b.TempDir()
	s := subs.Subscription{ID: "unit", Kind: "local", Selected: "profile"}
	a := &app{dir: dir, lib: subs.Library{Active: s.ID, Items: []subs.Subscription{s}}}
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	link, jobs := &fakeForward{}, &fakeJobs{}
	v := &homeVPN{
		jobs: jobs, link: link, subscription: s.ID, profile: s.Selected,
		network: &networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}},
		direct: func(context.Context) bool { return true },
	}
	a.vpn, a.conn = v, connection{core: core, best: "selected"}
	defer a.Shutdown()
	ctx := b.Context()
	a.checkHome(ctx, v, false)
	if !a.active() || link.count != 1 {
		b.Fatal("watchdog fixture")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a.checkHome(ctx, v, false)
	}
	b.StopTimer()
	if link.count != b.N+1 || v.recoveries != 0 || !a.active() || !jobs.Alive() || a.conn.core != core {
		b.Fatal("measured an inactive or replaced session")
	}
}

func BenchmarkPanelState(b *testing.B) {
	for _, n := range []int{16, 128} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			s := subs.Subscription{ID: "one", Kind: "local", Title: "Test"}
			for i := 0; i < n; i++ {
				s.Profiles = append(s.Profiles, subs.Profile{ID: strconv.Itoa(i), Name: "Profile " + strconv.Itoa(i), Network: "tcp", Country: "SE", Security: "tls", Members: []int{i}})
			}
			a := app{lib: subs.Library{Active: s.ID, Items: []subs.Subscription{s}}}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := json.Marshal(a.state()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestProfileResponseFields(t *testing.T) {
	s := subs.Subscription{ID: "one", Kind: "local", Profiles: []subs.Profile{{ID: "p", Name: "Test", Network: "tcp", Security: "TLS", Members: []int{1}, XrayJSON: []byte("private")}}}
	a := app{lib: subs.Library{Active: s.ID, Items: []subs.Subscription{s}}}
	raw, err := json.Marshal(a.state())
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Current struct{ Profiles []map[string]any }
	}
	if err := json.Unmarshal(raw, &response); err != nil || len(response.Current.Profiles) != 1 {
		t.Fatal("missing profile", err)
	}
	p := response.Current.Profiles[0]
	fields := []string{"id", "name", "country", "favorite", "members", "network", "security", "ms", "ping", "viaRelay", "relayEligible", "backup", "httpStatus", "omitted", "problem", "onlyDirect", "directProblem", "issues", "tested", "passed", "session"}
	if len(p) != len(fields) || p["network"] != "TCP" || p["members"] != float64(1) || p["relayEligible"] != true {
		t.Fatal("unexpected response", p)
	}
	for _, key := range fields {
		if _, ok := p[key]; !ok {
			t.Errorf("missing field %s", key)
		}
	}
}
