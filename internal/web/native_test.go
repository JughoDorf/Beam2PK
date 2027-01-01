package web

import (
	"context"
	"strings"
	"testing"

	"beam2pk/internal/subs"
)

func TestNativeUsesFreshProfile(t *testing.T) {
	text := `{"remarks":"profile","outbounds":[{"protocol":"vless","tag":"one","settings":{"address":"one.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}}]}`
	dir := t.TempDir()
	sub, err := subs.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	sub.Kind = "url"
	sub.Source = subs.Source{URL: "https://provider.invalid/sub", XrayJSON: true}
	sub.ID = subs.ID()
	sub.Selected = sub.Profiles[0].ID
	sub.NativeXray = true
	sub.RelayID = "saved"
	sub.SplitRU = true
	if err = sub.Stage(dir); err != nil {
		t.Fatal(err)
	}
	// A provider fetch includes the original source and URL kind. Change
	// only the native document, keeping the manually selected exit intact.
	freshText := strings.Replace(text, `"tag":"one"`, `"tag":"one","mux":{"enabled":false}`, 1)
	a := app{dir: dir, lib: subs.Library{Items: []subs.Subscription{sub}, Active: sub.ID}}
	a.fetch = func(_ context.Context, src subs.Source) (subs.Subscription, error) {
		if src != sub.Source {
			t.Fatal("wrong subscription source")
		}
		fresh, e := subs.Parse([]byte(freshText))
		fresh.Kind, fresh.Source = "url", src
		return fresh, e
	}
	s := a.lib.Current()
	ctx := context.Background()
	targets := []subs.Profile{s.Profiles[0]}
	nodes, e := a.verifiedNodes(ctx, s, targets...)
	if e != nil || len(nodes) != 1 || string(targets[0].XrayJSON) != freshText || s.Profiles[0].XrayJSON != nil {
		t.Fatalf("profile is stale or retained: nodes=%d status=%s err=%v", len(nodes), s.Status(), e)
	}
	if targets[0].Pinned == "" || targets[0].Pinned != nodes[0].Name || s.Profiles[0].Pinned != "" || s.Selected != sub.Selected || s.Member != 0 {
		t.Fatal("manual selection changed or runtime pin persisted")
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
