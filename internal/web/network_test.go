package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"context"
	"net/netip"
	"testing"
	"time"
)

type missingHooks struct {
	fakeForward
	cleanup error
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
