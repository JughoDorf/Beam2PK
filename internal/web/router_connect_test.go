package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/router/mock"
	"beam2pk/internal/subs"
	"context"
	"testing"
	"time"
)

func TestRouterQuickStart(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	s := a.lib.Current()
	s.Kind = "url"
	ctx := context.Background()
	calls, starts := 0, 0
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		calls++
		if calls > 1 {
			return subs.Subscription{}, subs.ErrDenied
		}
		fresh, err := subs.Parse([]byte(exampleData))
		fresh.Profiles = fresh.Profiles[1:]
		return fresh, err
	}
	a.run = func(context.Context, []subs.Node) ([]probe.Result, error) {
		t.Fatal("unnecessary scan")
		return nil, nil
	}
	a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
		starts++
		if calls != 1 || n.Host != "north.invalid" {
			t.Fatal("selection or fresh subscription ignored")
		}
		return &mock.Router{Running: true}, ok204(34), nil
	}
	if _, _, e := a.sessionAction(ctx, s, command{Action: "autoStart"}); e != nil || !a.active() || starts != 1 {
		t.Fatal(e)
	}
	if _, _, e := a.sessionAction(ctx, s, command{Action: "recheck", ID: s.Selected}); e != nil || a.active() || !s.Revoked || starts != 1 || calls != 2 || len(a.live) > 0 {
		t.Fatal("used stale credentials", e)
	}
}
func TestRouterManualAndReselection(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	s := a.lib.Current()
	ctx := context.Background()
	initial := s.Selected
	tries := 0
	a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
		tries++
		if n.Host == "north.invalid" {
			return &mock.Router{Running: true}, probe.Result{MS: 1, HTTPStatus: 200}, nil
		}
		return &mock.Router{Running: true}, ok204(38), nil
	}
	if _, _, e := a.sessionAction(ctx, s, command{Action: "start", ID: initial}); e == nil || a.active() || s.Selected != initial || tries != 1 {
		t.Fatal("manual change or false positive", e)
	}
	if _, _, e := a.sessionAction(ctx, s, command{Action: "autoStart"}); e != nil || !a.active() || s.Selected == initial || tries != 2 {
		t.Fatal("failed automatic fallback", e)
	}
}
func TestRouterBoundedGroup(t *testing.T) {
	a := autoFixture(t)
	a.trial = &keenetic.Trial{}
	s := a.lib.Current()
	nodes := []subs.Node{{Name: "one", UDP: true}, {Name: "two", UDP: true}, {Name: "three", UDP: true}, {Name: "tcp"}}
	p := subs.Profile{ID: "group", Members: []int{0, 1, 1, 2, 3}}
	starts, batches := 0, 0
	a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
		starts++
		if n.Name == "two" {
			return nil, probe.Result{}, probe.ErrAccess
		}
		if n.Name != "three" {
			t.Fatal("wrong member")
		}
		return &mock.Router{Running: true}, ok204(42), nil
	}
	a.run = func(_ context.Context, b []subs.Node) ([]probe.Result, error) {
		batches++
		if len(b) != 2 || b[0].Name != "one" || b[1].Name != "three" {
			t.Fatal("duplicate/unsupported nodes")
		}
		return []probe.Result{{MS: 1, HTTPStatus: 200}, ok204(25)}, nil
	}
	hint := sample{At: time.Now().Unix(), BestNode: "two", Result: ok204(20)}
	if _, _, e := a.routerConnect(context.Background(), s, []subs.Profile{p}, nodes, false, hint); e != nil || !a.active() || starts != 2 || batches != 1 || a.live[p.ID].MS != 42 {
		t.Fatal(e)
	}
}
