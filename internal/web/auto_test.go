package web

import (
	"context"
	"testing"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/mock"
	"beam2pk/internal/subs"
)

func autoFixture(t *testing.T) *app {
	t.Helper()
	dir := t.TempDir()
	s, e := subs.Parse([]byte(exampleData))
	if e != nil {
		t.Fatal(e)
	}
	s.ID = subs.ID()
	s.Kind = "local"
	s.Profiles = s.Profiles[1:]
	s.Selected = s.Profiles[1].ID
	if e = s.Stage(dir); e != nil {
		t.Fatal(e)
	}
	return &app{dir: dir, lib: subs.Library{Active: s.ID, Items: []subs.Subscription{s}}}
}
func ok204(ms int) probe.Result { return probe.Result{MS: ms, HTTPStatus: 204} }

func TestAutoSelectAndRecheck(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	ctx := context.Background()
	rounds := 0
	a.run = func(_ context.Context, ns []subs.Node) ([]probe.Result, error) {
		rounds++
		if rounds == 1 {
			return []probe.Result{ok204(10), ok204(40)}, nil
		}
		return []probe.Result{ok204(30), {Problem: probe.Timeout}}, nil
	}
	tries := 0
	var handle *mock.Router
	a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
		tries++
		if tries == 1 {
			if n.Host != "west.invalid" {
				t.Fatal("not fastest")
			}
			return nil, probe.Result{Problem: "tcpTimeout"}, probe.ErrAccess
		}
		handle = &mock.Router{Running: true, Result: probe.Result{Problem: probe.Timeout}}
		return handle, ok204(50), nil
	}
	if _, _, e := a.sessionAction(ctx, s, command{Action: "autoStart"}); e != nil {
		t.Fatal(e)
	}
	if tries != 2 || !a.conn.automatic || s.Selected != s.Profiles[1].ID || a.live[s.Profiles[0].ID].Problem != "tcpTimeout" {
		t.Fatal("wrong fallback")
	}
	if a.connectionState()["confirmed"] != true {
		t.Fatal("fresh session")
	}
	a.conn.checked -= lifetime
	if a.connectionState()["confirmed"] != false || !a.active() || a.state()["current"].(obj)["connected"] != false {
		t.Fatal("stale")
	}
	old := handle
	if _, _, e := a.sessionAction(ctx, s, command{Action: "recheck", ID: s.Selected}); e != nil {
		t.Fatal(e)
	}
	if rounds != 2 || tries != 3 || old.Alive() || s.Selected != s.Profiles[0].ID || !a.active() || a.conn.checked < time.Now().Unix()-2 {
		t.Fatal("failed reselection")
	}
	handle.Running = false
	if a.connectionState()["confirmed"] != false || a.active() {
		t.Fatal("dead core")
	}
}

func TestAutoRejectFalsePositive(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	initial := s.Selected
	a.run = func(context.Context, []subs.Node) ([]probe.Result, error) {
		return []probe.Result{{MS: 1, HTTPStatus: 200}, {MS: 3}}, nil
	}
	if _, _, e := a.sessionAction(context.Background(), s, command{Action: "autoStart"}); e != nil || a.active() || s.Selected != initial || a.conn.message == "" {
		t.Fatal("unconfirmed accepted", e)
	}
	s.Kind = "url"
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		return subs.Subscription{}, subs.ErrDenied
	}
	if changed, _, e := a.sessionAction(context.Background(), s, command{Action: "autoStart"}); e != nil || !changed || !s.Revoked || len(a.live) > 0 {
		t.Fatal("used refused subscription")
	}
}
func TestAutoPrefersNoRelay(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	s.RelayID = s.Profiles[1].ID
	a.run = func(_ context.Context, ns []subs.Node) ([]probe.Result, error) {
		if len(ns) == 2 {
			return []probe.Result{{Problem: probe.Timeout}, ok204(99)}, nil
		}
		return []probe.Result{{MS: 2, ViaRelay: true, HTTPStatus: 204}}, nil
	}
	a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
		if n.Host != "north.invalid" || n.Via != nil {
			t.Fatal("unnecessary relay")
		}
		return &mock.Router{Running: true}, ok204(42), nil
	}
	if _, _, e := a.sessionAction(context.Background(), s, command{Action: "autoStart"}); e != nil || !a.active() || a.conn.viaRelay {
		t.Fatal("incorrect route", e)
	}
}
func TestManualRecheckDoesNotSwitch(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	initial := s.Selected
	handle := &mock.Router{Running: true, Result: probe.Result{Problem: "refused"}}
	a.conn = connection{core: handle}
	if _, _, e := a.sessionAction(context.Background(), s, command{Action: "recheck", ID: initial}); e != nil || a.active() || s.Selected != initial || a.live[initial].Problem != "refused" {
		t.Fatal("manual recheck", e)
	}
}
