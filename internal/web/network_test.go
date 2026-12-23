package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
	"context"
	"net/netip"
	"testing"
	"time"
)

type missingHooks struct {
	fakeForward
	cleanup error
}

type expiredForward struct{ fakeForward }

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
				if calls > 8 && end == "denied" {
					return subs.Subscription{}, subs.ErrDenied
				}
				if calls > 8 && end == "changed" {
					return subs.Subscription{}, nil
				}
				return subs.Subscription{}, subs.ErrNetwork
			}
			for i := 1; i <= 8; i++ {
				v.retryAt = time.Time{}
				a.checkHome(ctx, v, false)
				left := time.Until(v.retryAt)
				if calls != i || a.vpn != v || jobs.closed || v.link != nil || a.conn.core != nil || left < retryDelay(i)-2*time.Second || left > 4*time.Minute {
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
					if a.vpn != v || v.link != nil || !newLink.closed || time.Until(v.retryAt) < 3*time.Minute {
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
		a.conn = connection{core: core}
		v := &homeVPN{link: f, jobs: j, network: &networkOptions{Mode: "tun", Scope: "home"}, direct: func(context.Context) bool { return true }, reconnect: true}
		a.vpn = v
		a.checkHome(context.Background(), v, false)
		if !f.closed || core.Alive() || v.link != nil {
			t.Fatal("old session retained")
		}
		if cleanup == nil {
			if a.vpn != v || v.retryAt.IsZero() || j.closed {
				t.Fatal("no retry after clean shutdown")
			}
		} else if a.vpn != nil || !j.closed || len(a.history) != 2 || a.history[0].Message != keenetic.ErrCleanup.Error() {
			t.Fatal("retry after unsafe shutdown or reason missing")
		}
	}
}

func TestNetworkChoice(t *testing.T) {
	a := autoFixture(t)
	o := networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "provider"}, Reconnect: true}
	if e := o.validate(); e != nil {
		t.Fatal(e)
	}
	if e := a.storeOptions(o); e != nil || a.networkSettings().Scope != "home" {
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
