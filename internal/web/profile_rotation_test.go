package web

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

func rotationCatalog(t *testing.T, pairs ...string) subs.Subscription {
	t.Helper()
	doc := "["
	for i := 0; i < len(pairs); i += 2 {
		if i != 0 {
			doc += ","
		}
		doc += fmt.Sprintf(`{"remarks":%q,"outbounds":[{"protocol":"vless","tag":"main","settings":{"address":%q,"port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}}]}`, pairs[i], pairs[i+1]+".invalid")
	}
	s, err := subs.Parse([]byte(doc + "]"))
	if err != nil {
		t.Fatal(err)
	}
	s.Kind, s.NativeXray, s.ProviderRules = "url", true, true
	s.Source = subs.Source{URL: "https://example.invalid/sub", HWID: "test"}
	s.ID, s.Selected = subs.ID(), s.Profiles[0].ID
	return s
}

// Parse a real fresh generation so the node ID, native document and UUID
// all change together. Editing only the normalized node would hide a mismatch.
func renewedCatalog(t *testing.T) subs.Subscription {
	t.Helper()
	v := rotationCatalog(t, "Aux", "other-new", "Primary", "old")
	raw := "[" + string(v.Profiles[0].XrayJSON) + "," + string(v.Profiles[1].XrayJSON) + "]"
	fresh, err := subs.Parse([]byte(strings.ReplaceAll(raw, "11111111-2222-4333-8444-555555555555", "22222222-3333-4444-8555-666666666666")))
	if err != nil {
		t.Fatal(err)
	}
	fresh.Kind, fresh.NativeXray, fresh.ProviderRules, fresh.Source = v.Kind, true, true, v.Source
	return fresh
}

func rotationPanel(t *testing.T, fresh subs.Subscription) *app {
	t.Helper()
	s := rotationCatalog(t, "Primary", "old", "Aux", "other")
	s.Profiles[0].Favorite = true
	a := &app{dir: t.TempDir(), trial: &keenetic.Trial{}}
	a.trial.UseProfiles()
	if err := s.Stage(a.dir); err != nil {
		t.Fatal(err)
	}
	a.lib = subs.Library{Active: s.ID, Items: []subs.Subscription{s}}
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) { return fresh, nil }
	return a
}

func TestNetworkStartSameEndpoint(t *testing.T) {
	for label, fresh := range map[string]subs.Subscription{
		"reordered": rotationCatalog(t, "Aux", "other-new", "Primary", "old"),
		"renewed":   renewedCatalog(t),
	} {
		t.Run(label, func(t *testing.T) {
			a := rotationPanel(t, fresh)
			s := a.lib.Current()
			prev, err := s.ProviderNodes(a.dir)
			if err != nil {
				t.Fatal(err)
			}
			selected, file := s.Selected, s.Provider
			a.live = map[string]sample{selected: {Result: ok204(1)}}
			called := 0
			a.openNetwork = func(ctx context.Context, sub *subs.Subscription, opt networkOptions, exclude string, short bool, p subs.Profile, nodes []subs.Node) (probe.Session, probe.Result, string, error) {
				called++
				exits, err := p.NativeExits(nodes)
				if err != nil || len(exits) != 1 || exits[0].Node.Host != "old.invalid" || p.Pinned != exits[0].Node.Name || exits[0].Node.UUID != fresh.Nodes[1].UUID || !p.Favorite || p.ID != selected || opt.Routing.Mode != "ru" || a.live != nil {
					t.Fatal("wrong fresh target, cached measurements or routing", err)
				}
				return &fakeGateway{make(chan struct{}), true, "PROXY"}, ok204(30), p.Pinned, nil
			}
			_, _, _, err = a.prepareNetwork(t.Context(), s, networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}}, "", false)
			after, readErr := s.ProviderNodes(a.dir)
			if err != nil || called != 1 || readErr != nil || !reflect.DeepEqual(prev, after) ||
				s.Provider != file || s.Selected != selected || s.Profiles[0].XrayJSON != nil || s.Profiles[0].Members[0] != 0 {
				t.Fatal("launch changed persistent configuration", err, readErr)
			}
		})
	}
}

func TestNetworkNeverGuessesIdentity(t *testing.T) {
	for name, modify := range map[string]func(*subs.Subscription){
		"different endpoint": func(s *subs.Subscription) { *s = rotationCatalog(t, "Primary", "different", "Aux", "other") },
		"missing":   func(s *subs.Subscription) { s.Profiles = s.Profiles[1:] },
		"country":   func(s *subs.Subscription) { s.Profiles[0].Country = "GB" },
		"ambiguous": func(s *subs.Subscription) { s.Profiles[1].Name = "Primary · 2" },
		"source":    func(s *subs.Subscription) { s.Source.URL += "-other" },
		"device":    func(s *subs.Subscription) { s.Source.HWID += "-other" },
		"empty":     func(s *subs.Subscription) { s.Profiles[0].XrayJSON = nil },
		"index":     func(s *subs.Subscription) { s.Profiles[0].Members = []int{20} },
		"revoked":   func(s *subs.Subscription) { s.Revoked = true },
		"expired":   func(s *subs.Subscription) { s.Expires = 1 },
		"format":    func(s *subs.Subscription) { s.Format = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			fresh := renewedCatalog(t)
			fresh.Profiles[0], fresh.Profiles[1] = fresh.Profiles[1], fresh.Profiles[0]
			modify(&fresh)
			a := rotationPanel(t, fresh)
			s := a.lib.Current()
			_, _, _, e := a.prepareNetwork(t.Context(), s, networkOptions{}, "", false)
			if !errors.Is(e, errCatalogChanged) || errors.Is(e, probe.ErrProfile) || s.Access != "unknown" {
				t.Fatal("wrong change diagnosis", e)
			}
		})
	}
}

func TestRunningProxyRejectsSecondRotation(t *testing.T) {
	fresh := renewedCatalog(t)
	a := rotationPanel(t, fresh)
	s := a.lib.Current()
	a.conn = connection{core: &fakeGateway{make(chan struct{}), true, "PROXY"}, members: nativeMembers(fresh.Profiles[1], fresh.Nodes)}
	if n, e := a.verifiedNodes(t.Context(), s, s.Profiles[0]); n == nil || e != nil {
		t.Fatal("same running profile rejected", e)
	}
	a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) {
		return rotationCatalog(t, "Primary", "old", "Aux", "other"), nil
	}
	if n, e := a.verifiedNodes(t.Context(), s, s.Profiles[0]); n != nil || e != nil || s.Notice != profilesChanged {
		t.Fatal("stale proxy confirmed", e)
	}
}

func TestShortTrialInheritsOnlyRouting(t *testing.T) {
	a := rotationPanel(t, renewedCatalog(t))
	opt := networkOptions{Mode: "tproxy", Scope: "home", Reconnect: true, AutoStart: true, Routing: probe.RouteOptions{Mode: "ru"}}
	if err := a.storeOptions(opt); err != nil {
		t.Fatal(err)
	}
	if a.state()["probeRouting"] != "ru" {
		t.Fatal("wrong routing in UI")
	}
	a.openNetwork = func(ctx context.Context, s *subs.Subscription, o networkOptions, exclude string, short bool, p subs.Profile, n []subs.Node) (probe.Session, probe.Result, string, error) {
		if !short || o.Scope != "client" || o.AutoStart || o.Reconnect || o.Mode != "tun" || o.Routing.Mode != "ru" {
			t.Fatal("trial scope or routing changed")
		}
		return &fakeGateway{make(chan struct{}), true, "PROXY"}, ok204(50), p.Pinned, nil
	}
	if _, _, _, err := a.prepareTUN(t.Context(), a.lib.Current(), true); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkSubscriptionError(t *testing.T) {
	for _, reason := range []error{subs.ErrDenied, subs.ErrTLS, subs.ErrExpired, subs.ErrTimeout, subs.ErrDNS, subs.ErrFormat, subs.ErrNotFound, subs.ErrRateLimit, subs.ErrXrayFormat} {
		a := rotationPanel(t, subs.Subscription{})
		a.fetch = func(context.Context, subs.Source) (subs.Subscription, error) { return subs.Subscription{}, reason }
		s := a.lib.Current()
		changed, _, err := a.connectNetwork(t.Context(), s, &homeVPN{profile: s.Selected, subscription: s.ID, network: &networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}}, capture: func(context.Context) (forwarding, error) { t.Fatal("intercepted"); return nil, nil }}, true)
		if !changed || !errors.Is(err, reason) || s.Revoked != (reason == subs.ErrDenied) || s.Notice != reason.Error() {
			t.Fatal("provider failure lost", reason, err)
		}
	}
}
