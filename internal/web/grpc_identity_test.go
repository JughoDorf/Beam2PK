package web

import (
	"strings"
	"testing"

	"beam2pk/internal/subs"
)

func TestXrayGRPCRefreshBinding(t *testing.T) {
	const one = `{"protocol":"vless","tag":"one","settings":{"address":"one.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555"},"streamSettings":{"network":"grpc","security":"tls","grpcSettings":{"serviceName":"svc","authority":"a.invalid","multiMode":false}}}`
	two := strings.NewReplacer(`"tag":"one"`, `"tag":"two"`, "a.invalid", "b.invalid").Replace(one)
	parse := func(exits ...string) subs.Subscription {
		t.Helper()
		s, err := subs.Parse([]byte(`{"remarks":"group","outbounds":[` + strings.Join(exits, ",") + `]}`))
		if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != len(exits) {
			t.Fatal("gRPC exits merged or dropped", err)
		}
		s.Kind, s.NativeXray, s.ProviderRules = "url", true, true
		return s
	}
	dir := t.TempDir()
	s := parse(one, two)
	s.ID, s.Selected, s.Member = subs.ID(), s.Profiles[0].ID, 1
	if err := s.Stage(dir); err != nil {
		t.Fatal(err)
	}
	lib := subs.Library{Active: s.ID, Items: []subs.Subscription{s}}
	if err := lib.Save(dir); err != nil {
		t.Fatal(err)
	}
	lib, err := subs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := lib.Current()
	saved, err := old.ProviderNodes(dir)
	if err != nil {
		t.Fatal(err)
	}
	reversed := parse(two, one)
	retainChoices(old, &reversed, saved, 1)
	if reversed.Selected != s.Selected || reversed.Member != 2 || !reuseNodes(saved, &reversed) {
		t.Fatal("reordering lost the chosen authority or forced a provider rewrite")
	}
	reversed.Provider = old.Provider
	reused, err := reversed.ProviderNodes(dir)
	if err != nil || nodeOrder(saved, reused) == nil {
		t.Fatal("reused provider lost transport binding", err)
	}
	renewed := parse(two, strings.Replace(one, "11111111", "22222222", 1))
	retainChoices(&reversed, &renewed, reused, 2)
	if renewed.Selected != s.Selected || renewed.Member != 2 {
		t.Fatal("unambiguous credential rotation lost selection")
	}
	for _, changed := range []string{
		strings.Replace(one, "a.invalid", "c.invalid", 1),
		strings.Replace(one, "false", "true", 1),
	} {
		fresh := parse(two, changed)
		targets := []subs.Profile{old.Profiles[0]}
		if verifiedProfiles(old.Profiles, saved, &fresh) != nil || bindFreshProfiles(old, &fresh, saved, targets) {
			t.Fatal("changed gRPC route accepted at launch")
		}
		retainChoices(old, &fresh, saved, 3)
		if fresh.Selected != "" || fresh.Member != 0 || fresh.Notice != chooseAgain {
			t.Fatal("refresh must require a manual selection")
		}
	}
	// Older versions could not distinguish the original authority. Even a
	// matching display key must not prove that the old exit was the default.
	legacy := *old
	legacy.GRPCBindings = nil
	missing, err := legacy.ProviderNodes(dir)
	if err != nil {
		t.Fatal("legacy generation unreadable", err)
	}
	next := parse(two, one)
	retainChoices(&legacy, &next, missing, 4)
	if next.Selected != "" || next.Notice != chooseAgain {
		t.Fatal("unverified legacy choice reused")
	}
}
