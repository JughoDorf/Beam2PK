package probe

import (
	"slices"
	"testing"
)

func TestVideoOriginsBounded(t *testing.T) {
	names := diagnosticNames("", "youtube")
	if !slices.Equal(names, []string{"www.youtube.com", "youtubei.googleapis.com", "i.ytimg.com", "redirector.googlevideo.com"}) {
		t.Fatal(names)
	}
	for _, args := range [][2]string{{"youtube.com", "youtube"}, {"other.invalid", "chatgpt"}, {"", "other"}, {"", ""}, {"invalid/path", ""}} {
		if diagnosticNames(args[0], args[1]) != nil {
			t.Fatal(args)
		}
	}
	if !slices.Equal(diagnosticNames("Example.org.", ""), []string{"example.org"}) {
		t.Fatal("offline lookup rejected")
	}
	// All probes must be suppressed before the dial, including a partial
	// or possibly blocked plan. The loopback port must never be reached.
	routes := []RouteExplanation{
		{Host: names[0], Route: "blocked", Proxy: &RouteExplanation{Route: "vpn"}},
		{Host: names[1], Route: "vpn", Proxy: &RouteExplanation{Route: "blocked"}},
		{Host: names[2], Route: "unknown", Proxy: &RouteExplanation{Route: "vpn"}},
	}
	got := checkVideoRoutes(t.Context(), "127.0.0.1:1", routes)
	if len(got) != 4 {
		t.Fatal(got)
	}
	for i, status := range []string{"blocked", "blocked", "skipped", "skipped"} {
		if got[i] != (ChatCheck{Host: names[i], Kind: "https", Status: status}) {
			t.Fatal(got)
		}
	}
}
