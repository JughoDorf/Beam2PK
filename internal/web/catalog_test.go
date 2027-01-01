package web

import (
	"context"
	"testing"

	"beam2pk/internal/subs"
)

func TestCatalogEmptyALPNAfterReload(t *testing.T) {
	const profiles = `[
		{"remarks":"A","outbounds":[{"protocol":"vless","settings":{"address":"one.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555"},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"alpn":[]}}}]},
		{"remarks":"B","outbounds":[{"protocol":"vless","settings":{"address":"two.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555"},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"alpn":["h2"]}}}]}
	]`
	fetch := func(context.Context, subs.Source) (subs.Subscription, error) {
		s, err := subs.Parse([]byte(profiles))
		s.Kind, s.NativeXray, s.ProviderRules = "url", true, true
		return s, err
	}
	dir := t.TempDir()
	s, err := fetch(t.Context(), subs.Source{})
	if err != nil || len(s.Nodes) != 2 || s.Nodes[0].ALPN == nil {
		t.Fatal("expected an explicit empty ALPN list", err)
	}
	s.ID = subs.ID()
	name := s.Nodes[0].Name
	if err := s.Stage(dir); err != nil {
		t.Fatal(err)
	}
	lib := subs.Library{Active: s.ID, Items: []subs.Subscription{s}}
	if err := lib.Save(dir); err != nil {
		t.Fatal(err)
	}
	lib, err = subs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	current := lib.Current()
	saved, err := current.ProviderNodes(dir)
	if err != nil || len(saved) != 2 || saved[0].ALPN != nil || saved[0].Name != name {
		t.Fatal("expected YAML to omit empty ALPN and keep the original node name", err)
	}
	fresh, err := fetch(t.Context(), current.Source)
	if err != nil || nodeOrder(saved, fresh.Nodes) == nil || nodeOrder(fresh.Nodes, saved) == nil {
		t.Fatal("same subscription should reuse its saved generation", err)
	}
	if fresh.Nodes[0].ALPN == nil || saved[0].ALPN != nil {
		t.Fatal("comparison mutated a node")
	}
	a := app{dir: dir, fetch: fetch}
	for _, profile := range current.Profiles {
		targets := []subs.Profile{profile}
		nodes, err := a.verifiedNodes(t.Context(), current, targets...)
		if err != nil || len(nodes) != 2 {
			t.Fatal("an unchanged profile should still be available", err)
		}
		if exits, err := targets[0].NativeExits(nodes); err != nil || len(exits) != 1 {
			t.Fatal("native profile no longer matches the saved nodes", err)
		}
	}
}

func TestCatalogRejectsNodeChangesWithEmptyALPN(t *testing.T) {
	profiles := []subs.Profile{{Name: "A", Members: []int{0}}}
	saved := []subs.Node{{Name: "stable", Host: "unit.invalid", UUID: "11111111-2222-4333-8444-555555555555", Port: 443, TLS: true}}
	for name, change := range map[string]func(*subs.Node){
		"uuid": func(n *subs.Node) { n.UUID = "22222222-2222-4333-8444-555555555555" },
		"host": func(n *subs.Node) { n.Host = "another.invalid" },
		"port": func(n *subs.Node) { n.Port++ },
		"sni":  func(n *subs.Node) { n.SNI = "site.invalid" },
		"tls":  func(n *subs.Node) { n.TLS = false },
		"alpn": func(n *subs.Node) { n.ALPN = []string{"h2"} },
		"name": func(n *subs.Node) { n.Name = "changed" },
	} {
		t.Run(name, func(t *testing.T) {
			node := saved[0]
			node.ALPN = []string{}
			change(&node)
			fresh := subs.Subscription{Nodes: []subs.Node{node}, Profiles: profiles}
			if nodeOrder(saved, fresh.Nodes) != nil || verifiedProfiles(profiles, saved, &fresh) != nil {
				t.Fatal("node change was ignored")
			}
		})
	}
}
