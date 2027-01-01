package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
	"context"
	"testing"
	"time"
)

func TestLive(t *testing.T) {
	dir := t.TempDir()
	const one = "vless://11111111-2222-4333-8444-555555555555@unit.invalid:443?security=tls#A"
	const two = "vless://11111111-2222-4333-8444-555555555555@next.invalid:443?security=tls#B"
	fixture := func() subs.Subscription {
		s, err := subs.Parse([]byte(one + "\n" + two))
		if err != nil {
			t.Fatal(err)
		}
		s.Profiles[0].Members = []int{0, 1}
		s.Kind = "url"
		s.ID = "test"
		return s
	}
	s := fixture()
	s.Selected, s.Member = s.Profiles[0].ID, 1
	if err := s.Stage(dir); err != nil {
		t.Fatal(err)
	}
	calls := 0
	a := app{dir: dir, fetch: func(context.Context, subs.Source) (subs.Subscription, error) { return fixture(), nil }, run: func(ctx context.Context, nodes []subs.Node) ([]probe.Result, error) {
		calls++
		if len(nodes) != 2 || nodes[0].Network != "tcp" || !nodes[0].TLS {
			t.Fatal("provider mismatch")
		}
		return []probe.Result{{HTTPStatus: 204, MS: 78}, {HTTPStatus: 204, MS: 34}}, nil
	}}
	ctx := context.Background()
	if _, _, e := a.measure(ctx, &s, ""); e != nil {
		t.Fatal(e)
	}
	id := s.Profiles[0].ID
	if r := a.recent(&s, id); r.MS != 78 || r.Passed != 1 || calls != 1 || a.live[s.Profiles[1].ID].MS != 34 {
		t.Fatal(r, calls)
	}
	a.run = func(_ context.Context, nodes []subs.Node) ([]probe.Result, error) {
		if len(nodes) != 1 || nodes[0].Host != "unit.invalid" {
			t.Fatal("measured an unselected group member")
		}
		return []probe.Result{{Problem: probe.Timeout}}, nil
	}
	if _, _, e := a.measure(ctx, &s, id); e != nil {
		t.Fatal(e)
	}
	if r := a.recent(&s, id); r.Problem != probe.Timeout || r.MS != 0 || r.Issues[probe.Timeout] != 1 || len(r.Issues) != 1 {
		t.Fatal("failure breakdown")
	}
	tmp := a.live[id]
	tmp.At = time.Now().Unix() - lifetime
	a.live[id] = tmp
	if a.recent(&s, id).MS != 0 {
		t.Fatal("stale")
	}
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		return subs.Subscription{}, subs.ErrDenied
	}
	if changed, _, e := a.measure(ctx, &s, id); !changed || e != nil || len(a.live) > 0 || s.Status() != "revoked" || calls != 1 {
		t.Fatal("used cached nodes after denial")
	}
	if _, _, e := a.measure(ctx, &s, id); e == nil {
		t.Fatal("rechecked revoked source")
	}
	s.Revoked = false
	s.Access = ""
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) { return subs.Parse([]byte(two)) }
	a.measure(ctx, &s, id)
	if s.Status() != "unknown" || calls != 1 {
		t.Fatal("used removed node")
	}
	s.Kind = "local"
	s.Expires = time.Now().Unix() - 1
	if _, _, e := a.measure(ctx, &s, id); e == nil {
		t.Fatal("used expired node")
	}
	s.Expires = 0
	s.Disabled = true
	if _, _, e := a.measure(ctx, &s, id); e == nil {
		t.Fatal("used disabled node")
	}
}
