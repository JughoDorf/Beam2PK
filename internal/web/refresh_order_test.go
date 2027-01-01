package web

import (
	"context"
	"errors"
	"testing"

	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

func orderFixture(t *testing.T, old, fresh subs.Subscription) *app {
	t.Helper()
	a := &app{dir: t.TempDir(), trial: &keenetic.Trial{}}
	a.trial.UseProfiles()
	old.Profiles[1].Favorite = true
	old.Selected = old.Profiles[1].ID
	if err := old.Stage(a.dir); err != nil {
		t.Fatal(err)
	}
	a.lib = subs.Library{Active: old.ID, Items: []subs.Subscription{old}}
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) { return fresh, nil }
	return a
}

func TestSameLabelReordered(t *testing.T) {
	for _, name := range []string{"West", ""} {
		a := orderFixture(t, rotationCatalog(t, name, "one", name, "two"), rotationCatalog(t, name, "two", name, "one"))
		s := a.lib.Current()
		file, selected := s.Provider, s.Selected
		ok, drop, err := a.apply(t.Context(), &a.lib, command{Action: "check"})
		if !ok || err != nil || s.Profiles[0].ID != selected || s.Selected != selected || !s.Profiles[0].Favorite || s.Profiles[1].Favorite {
			t.Fatal("duplicate/unnamed profile changed identity", err)
		}
		if file != s.Provider || drop != "" {
			t.Fatal("rewrote unchanged router provider")
		}
		nodes, err := s.ProviderNodes(a.dir)
		if err != nil || nodes[s.Profiles[0].Members[0]].Host != "two.invalid" {
			t.Fatal("wrong saved member", err)
		}
	}
}

func TestReorderedNativeDocumentBeforeRefresh(t *testing.T) {
	a := orderFixture(t, rotationCatalog(t, "West", "one", "West", "two"), rotationCatalog(t, "West", "two", "West", "one"))
	s := a.lib.Current()
	targets := []subs.Profile{s.Profiles[1]}
	nodes, err := a.verifiedNodes(t.Context(), s, targets...)
	if err != nil || len(nodes) != 2 {
		t.Fatal("same endpoints refused", err)
	}
	exits, err := targets[0].NativeExits(nodes)
	if err != nil || len(exits) != 1 || exits[0].Node.Host != "two.invalid" {
		t.Fatal("wrong Xray document", err)
	}
}

func sameExitDifferentRules(t *testing.T, label, host string) subs.Subscription {
	t.Helper()
	base := rotationCatalog(t, label, host)
	doc := string(base.Profiles[0].XrayJSON)
	raw := "[" + doc + "," + `{"routing":{"domainStrategy":"IPIfNonMatch"},` + doc[1:] + "]"
	v, err := subs.Parse([]byte(raw))
	if err != nil || len(v.Profiles) != 2 {
		t.Fatal("different rules were merged", err)
	}
	v.Source, v.Kind, v.NativeXray, v.ProviderRules = base.Source, base.Kind, true, true
	return v
}

func TestIdenticalDuplicateDocuments(t *testing.T) {
	old := rotationCatalog(t, "A", "one", "A", "one")
	next := rotationCatalog(t, "A", "one", "A", "one")
	if len(old.Profiles) != 1 || old.Duplicates < 1 || len(next.Profiles) != 1 || verifiedProfiles(old.Profiles, old.Nodes, &next) == nil {
		t.Fatal("identical duplicate blocked an explicit choice")
	}
	old = sameExitDifferentRules(t, "A", "one")
	next = sameExitDifferentRules(t, "A", "one")
	if verifiedProfiles(old.Profiles, old.Nodes, &next) != nil {
		t.Fatal("ambiguous documents bound by position")
	}
}

func TestRefreshRejectsBrokenProvider(t *testing.T) {
	for _, bad := range []string{"<html>", "proxies: []", "[{", "proxies:\n  - {type: ss, name: other}"} {
		a := orderFixture(t, rotationCatalog(t, "West", "one", "East", "two"), subs.Subscription{})
		s := a.lib.Current()
		file, selected := s.Provider, s.Selected
		a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) { return subs.Parse([]byte(bad)) }
		changed, drop, err := a.apply(t.Context(), &a.lib, command{Action: "check"})
		nodes, readErr := s.ProviderNodes(a.dir)
		if err != nil || !changed || readErr != nil || drop != "" || s.Provider != file || s.Selected != selected || s.Notice == "" || len(nodes) != 2 || !s.Profiles[1].Favorite {
			t.Fatal("broken response damaged the active generation")
		}
	}
}

func TestLostSelectionOnRefresh(t *testing.T) {
	for _, fresh := range []subs.Subscription{
		rotationCatalog(t, "West", "one", "West", "new"),
		rotationCatalog(t, "West", "one"),
		sameExitDifferentRules(t, "West", "two"),
	} {
		a := orderFixture(t, rotationCatalog(t, "West", "one", "West", "two"), fresh)
		s := a.lib.Current()
		ok, _, err := a.apply(t.Context(), &a.lib, command{Action: "check"})
		if !ok || err != nil || s.Selected != "" || s.Notice == "" {
			t.Fatal("ambiguous profile was silently selected", err)
		}
		for _, p := range s.Profiles {
			if p.Favorite {
				t.Fatal("favorite reassigned to the wrong node")
			}
		}
		if _, _, err := a.sessionAction(t.Context(), s, command{Action: "start"}); !errors.Is(err, errAction) {
			t.Fatal("missing choice started", err)
		}
		if _, _, err := a.apply(t.Context(), &a.lib, command{Action: "select", ID: s.Profiles[0].ID}); err != nil || s.Notice != "" || s.Selected == "" {
			t.Fatal("explicit selection failed", err)
		}
	}
}

func TestRepeatedRefreshDoesNotAdoptReusedLabel(t *testing.T) {
	a := orderFixture(t, rotationCatalog(t, "West", "one", "East", "two"), subs.Subscription{})
	selected := a.lib.Current().Selected
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		return rotationCatalog(t, "East", "replaced", "West", "one"), nil
	}
	for range 3 {
		changed, _, err := a.apply(t.Context(), &a.lib, command{Action: "check"})
		s := a.lib.Current()
		if !changed || err != nil || s.Selected != "" || s.Member != 0 || s.Notice != chooseAgain ||
			s.Profiles[0].ID == selected || s.Profiles[0].Favorite {
			t.Fatal("a replacement inherited a previous choice or hid the need to select", err)
		}
	}
	s := a.lib.Current()
	if _, _, err := a.apply(t.Context(), &a.lib, command{Action: "select", ID: s.Profiles[0].ID}); err != nil || s.Notice != "" {
		t.Fatal("manual choice should clear the warning", err)
	}
}

func TestRepeatedRefreshKeepsPinnedEndpointAfterReopen(t *testing.T) {
	for _, engine := range []string{"xray", "mihomo"} {
		t.Run(engine, func(t *testing.T) {
			a, host := recoveryPanel(t, engine)
			s := a.lib.Current()
			id, provider := s.Selected, s.Provider
			if _, _, err := a.apply(t.Context(), &a.lib, command{Action: "favorite", ID: id}); err != nil {
				t.Fatal(err)
			}
			fetch := a.fetch
			for i := range 12 {
				a.fetch = func(ctx context.Context, src subs.Source) (subs.Subscription, error) {
					v, err := fetch(ctx, src)
					if err == nil && i%2 == 1 {
						if engine == "xray" {
							m := v.Profiles[0].Members
							m[0], m[1] = m[1], m[0]
						} else {
							v.Profiles[0], v.Profiles[1] = v.Profiles[1], v.Profiles[0]
						}
					}
					return v, err
				}
				changed, drop, err := a.apply(t.Context(), &a.lib, command{Action: "check"})
				if err != nil || !changed || drop != "" || a.lib.Save(a.dir) != nil {
					t.Fatal("unexpected provider rewrite or failed refresh", i, err)
				}
				a.lib, err = subs.Open(a.dir)
				if err != nil {
					t.Fatal(err)
				}
				s = a.lib.Current()
				if s == nil || s.Selected != id || s.Provider != provider || s.Notice != "" {
					t.Fatal("lost selection after refresh", i)
				}
				nodes, err := s.ProviderNodes(a.dir)
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, p := range s.Profiles {
					if p.ID == id {
						if found || !p.Favorite || pinSelected(s, &p, nodes, s.Member) != nil || !recoveryExitMatches(p, nodes, host) {
							t.Fatal("wrong endpoint or favorite after refresh", i)
						}
						found = true
					}
				}
				if !found {
					t.Fatal("missing selected profile", i)
				}
			}
		})
	}
}
