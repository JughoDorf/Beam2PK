package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

func TestSampleSnapshotExpiry(t *testing.T) {
	s := &subs.Subscription{Kind: "url"}
	a := &app{live: map[string]sample{
		"old":    {At: 500 - lifetime},
		"recent": {At: 501 - lifetime},
		"future": {At: 501},
	}}
	if got := a.recentSamples(s, 500); len(got) != 1 || got["recent"].At == 0 {
		t.Fatal("snapshot retained stale samples")
	}
	s.Revoked = true
	if a.recentSamples(s, 500) != nil || a.live != nil {
		t.Fatal("revoked samples retained")
	}
}

func TestRecoveryHintDoesNotEchoProvider(t *testing.T) {
	for _, err := range []error{subs.ErrDNS, subs.ErrTLS, subs.ErrRateLimit} {
		got := recoveryHint(fmt.Errorf("private-name: %w", err))
		if got != err.Error() || strings.Contains(got, "private-name") {
			t.Fatal("unsafe or unclear hint")
		}
	}
}

func TestDiagnosticSnapshot(t *testing.T) {
	a := mihomoFixture(t, testURI, false)
	// A broken first entry must not hide a second, valid provider.
	a.lib.Items = append([]subs.Subscription{{ID: "missing", Provider: "invalid"}}, a.lib.Items...)
	a.record("first")
	d := a.diagnostics()
	if d["files"] != false || d["saved"] != 1 || d["nodes"] != 1 {
		t.Fatal("incorrect file or node count", d["files"], d["saved"], d["nodes"])
	}
	for i := 0; i < 32; i++ {
		a.record("next")
	}
	if len(a.history) != 16 || d["history"].([]event)[0].Message != "first" {
		t.Fatal("history is unbounded or changed after snapshot")
	}
}

func TestDiagnosticPrivacyAndRepeatedFailures(t *testing.T) {
	a := mihomoFixture(t, testURI, false)
	const marker = "fixture-hidden"
	const mac = "02:00:00:00:00:01"
	const address = "192.0.2.41"
	msg := errCheckTime.Error() + " https://" + marker + ".invalid/" + address
	a.rememberFault("Проверка VPN", msg)
	for i := 0; i < 80; i++ {
		a.record(msg)
	}
	d := a.diagnostics()
	h := d["history"].([]event)
	if len(h) != 1 || h[0].Count != 80 || h[0].FirstAt == 0 || h[0].FirstAt > h[0].At {
		t.Fatal("duplicate diagnostic messages or incorrect interval")
	}
	if h[0].Summary != errCheckTime.Error() || d["lastFault"].(fault).Reason != h[0].Summary {
		t.Fatal("sanitized stage-specific reason was lost")
	}
	policy := diagnosticPolicy(&networkOptions{
		Mode: "tun", Scope: "selected", Clients: []string{mac},
		Groups: []routeGroup{{Name: marker, Enabled: true, Entries: []string{marker + ".invalid"}}},
		Routing: probe.RouteOptions{Mode: "services", Direct: []string{address}},
	})
	if policy["clientCount"] != 1 || policy["groupCount"] != 1 || policy["routing"].(obj)["vpnCount"] != 1 {
		t.Fatal("lost policy counters")
	}
	data, err := json.Marshal([]obj{d, policy})
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{marker, mac, address} {
		if strings.Contains(string(data), private) {
			t.Fatal("unexpected private field in diagnostic JSON")
		}
	}
}
