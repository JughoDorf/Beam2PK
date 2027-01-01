package web

import (
	"context"
	"errors"
	"testing"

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

func TestStartupTimeoutDoesNotInvalidateProfile(t *testing.T) {
	for _, failure := range []error{probe.ErrCoreSlow, probe.ErrCoreHandshake} {
		a := autoFixture(t)
		s := a.lib.Current()
		id := s.Selected
		a.run = func(context.Context, []subs.Node) ([]probe.Result, error) { return nil, failure }
		if _, _, err := a.measure(t.Context(), s, id); err != failure {
			t.Fatal("startup reason was hidden", err)
		}
		if s.Selected != id || len(a.live) != 0 || a.active() {
			t.Fatal("startup failure changed profile state")
		}
	}
}

func TestRetiredAutoActionsNeverStart(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	initial := s.Selected
	a.run = func(context.Context, []subs.Node) ([]probe.Result, error) {
		t.Fatal("automatic scan")
		return nil, nil
	}
	a.start = func(context.Context, subs.Node, int, int64) (probe.Session, probe.Result, error) {
		t.Fatal("automatic start")
		return nil, probe.Result{}, nil
	}
	for _, action := range []string{"autoStart", "diagnoseAuto"} {
		if _, _, err := a.sessionAction(t.Context(), s, command{Action: action, ID: initial}); !errors.Is(err, errAction) || a.active() || s.Selected != initial {
			t.Fatal("accepted retired action", action, err)
		}
	}
}

func TestManualSessionNeverReselects(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	initial, other := s.Selected, s.Profiles[0].ID
	a.live = map[string]sample{other: {Result: ok204(1)}}
	handle := &mock.Router{Running: true, Result: probe.Result{Problem: probe.Timeout}}
	tries := 0
	a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
		tries++
		if n.Host != "north.invalid" || n.Via != nil {
			t.Fatal("changed the selected exit")
		}
		return handle, ok204(50), nil
	}
	if _, _, err := a.sessionAction(t.Context(), s, command{Action: "start", ID: initial}); err != nil || a.connectionState()["confirmed"] != true {
		t.Fatal("manual launch", err)
	}
	a.conn.checked -= lifetime
	if a.connectionState()["confirmed"] != false || !a.active() || a.state()["current"].(obj)["connected"] != false {
		t.Fatal("stale confirmation")
	}
	if _, _, err := a.sessionAction(t.Context(), s, command{Action: "recheck", ID: initial}); err != nil ||
		tries != 1 || handle.Alive() || a.active() || s.Selected != initial || a.live[initial].Problem != probe.Timeout {
		t.Fatal("replaced a failed connection", err)
	}
}

func TestManualRejectFalsePositiveAndRefusal(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	initial := s.Selected
	c := command{Action: "start", ID: initial}
	tries := 0
	a.start = func(context.Context, subs.Node, int, int64) (probe.Session, probe.Result, error) {
		tries++
		return &mock.Router{Running: true}, probe.Result{MS: 1, HTTPStatus: 200}, nil
	}
	if _, _, err := a.sessionAction(t.Context(), s, c); err != nil || a.active() || s.Selected != initial || a.conn.message == "" {
		t.Fatal("unconfirmed accepted", err)
	}
	s.Kind = "url"
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		return subs.Subscription{}, subs.ErrDenied
	}
	if changed, _, err := a.sessionAction(t.Context(), s, c); err != nil || !changed || !s.Revoked || len(a.live) > 0 || tries != 1 {
		t.Fatal("used refused subscription", err)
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
