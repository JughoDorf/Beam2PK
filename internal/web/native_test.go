package web

import (
	"beam2pk/internal/subs"
	"context"
	"testing"
)

func TestNativeUsesFreshProfile(t *testing.T) {
	text := `{"remarks":"profile","outbounds":[{"protocol":"vless","tag":"one","settings":{"address":"one.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}}]}`
	dir := t.TempDir()
	sub, err := subs.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	sub.Kind = "url"
	sub.ID = subs.ID()
	sub.NativeXray = true
	sub.RelayID = "saved"
	sub.SplitRU = true
	if err = sub.Stage(dir); err != nil {
		t.Fatal(err)
	}
	a := app{dir: dir, lib: subs.Library{Items: []subs.Subscription{sub}, Active: sub.ID}, fetch: func(context.Context, subs.Source) (subs.Subscription, error) { return subs.Parse([]byte(text)) }}
	s := a.lib.Current()
	ctx := context.Background()
	targets := []subs.Profile{s.Profiles[0]}
	if _, e := a.verifiedNodes(ctx, s, targets...); e != nil || len(targets[0].XrayJSON) == 0 || s.Profiles[0].XrayJSON != nil {
		t.Fatal("profile is stale or retained", e)
	}
	if _, _, e := a.apply(ctx, &a.lib, command{Action: "relay"}); e == nil {
		t.Fatal("Xray allowed relay")
	}
	if _, _, e := a.apply(ctx, &a.lib, command{Action: "routing", ID: "provider"}); e != nil || !s.ProviderRules {
		t.Fatal("provider routing unavailable")
	}
	if _, _, e := a.apply(ctx, &a.lib, command{Action: "engine", ID: "mihomo"}); e != nil || s.NativeXray || s.ProviderRules || !s.SplitRU || s.RelayID != "saved" {
		t.Fatal("Mihomo settings changed")
	}
}
