package web

import (
	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
	"context"
	"testing"
)

func TestSavedRelayCannotChangeManualSelection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, e := subs.Parse([]byte(exampleData))
	if e != nil {
		t.Fatal(e)
	}
	s.ID = "local"
	s.Kind = "local"
	if e = s.Stage(dir); e != nil {
		t.Fatal(e)
	}
	a := app{dir: dir, lib: subs.Library{Active: s.ID, Items: []subs.Subscription{s}}}
	selected := a.lib.Current()
	relayID := selected.Profiles[2].ID
	exitID := selected.Profiles[1].ID
	if _, _, e = a.apply(ctx, &a.lib, command{Action: "relay", ID: selected.Profiles[0].ID}); e == nil {
		t.Fatal("group accepted as relay")
	}
	if _, _, e = a.apply(ctx, &a.lib, command{Action: "relay", ID: relayID}); e != nil {
		t.Fatal(e)
	}
	count := 0
	a.run = func(_ context.Context, ns []subs.Node) ([]probe.Result, error) {
		count++
		if count == 1 && len(ns) == 2 && ns[0].Via == nil && ns[1].Via == nil {
			return []probe.Result{{Problem: probe.Timeout}, {HTTPStatus: 204, MS: 77}}, nil
		}
		t.Fatal("implicit relay or extra scan")
		return nil, nil
	}
	if _, _, e = a.measure(ctx, selected, ""); e != nil {
		t.Fatal(e)
	}
	if count != 1 || a.live[exitID].MS != 0 || a.live[exitID].Problem != probe.Timeout || a.live[relayID].MS != 77 || len(a.live) != 2 {
		t.Fatal("unexpected fallback or measurement of an unselected group")
	}
	if _, _, err := a.measure(ctx, selected, selected.Profiles[0].ID); err != errMember || count != 1 {
		t.Fatal("probed a group without an explicit server", err)
	}
	selected.Selected = exitID
	attempts := 0
	a.start = func(_ context.Context, n subs.Node, _ int, _ int64) (probe.Session, probe.Result, error) {
		attempts++
		if n.Host != "west.invalid" || n.Via != nil {
			t.Fatal("unexpected exit or relay")
		}
		return nil, probe.Result{}, probe.ErrAccess
	}
	if _, _, err := a.sessionAction(ctx, selected, command{Action: "start", ID: exitID}); err != probe.ErrAccess || attempts != 1 || a.active() || selected.Selected != exitID {
		t.Fatal("implicit relay on failure", err, attempts)
	}
	count = 0
	if _, _, err := a.measureRoutes(ctx, selected, "", false); err != nil || count != 1 || !a.live[exitID].OnlyDirect || a.live[exitID].MS != 0 || a.live[exitID].Problem != probe.Timeout || selected.RelayID != relayID {
		t.Fatal("direct-only check changed fallback or used a relay", err)
	}
	if _, _, err := a.apply(ctx, &a.lib, command{Action: "relay"}); err != nil || selected.RelayID != "" {
		t.Fatal("relay still enabled")
	}
	if _, _, err := a.sessionAction(ctx, selected, command{Action: "start", ID: exitID}); err != probe.ErrAccess || attempts != 2 || a.active() {
		t.Fatal("fallback after disabling")
	}
	if _, ok := relayed(subs.Node{TLS: false}, &subs.Node{TLS: true}); ok {
		t.Fatal("plaintext exit")
	}
}
