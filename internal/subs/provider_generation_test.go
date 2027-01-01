package subs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestProviderMissingMember(t *testing.T) {
	dir := t.TempDir()
	s, err := Parse([]byte(uri + "\n" + strings.Replace(uri, "unit.invalid", "second.invalid", 1)))
	if err != nil || len(s.Profiles) != 2 || len(s.Nodes) != 2 {
		t.Fatal("two-node fixture", err)
	}
	s.Selected = s.Profiles[1].ID
	original := s.Nodes
	if err := s.Stage(dir); err != nil {
		t.Fatal(err)
	}
	small, err := Parse([]byte(uri))
	if err != nil || small.Stage(dir) != nil {
		t.Fatal("one-node fixture", err)
	}
	short, err := os.ReadFile(filepath.Join(dir, small.Provider, "sub_main.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := yaml.Marshal(map[string][]Node{"proxies": original[:1]})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, s.Provider, "sub_main.yaml")
	for _, wire := range [][]byte{short, legacy} {
		if err := os.WriteFile(path, wire, 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := s.ProviderNodes(dir); !errors.Is(err, ErrFormat) || got != nil {
			t.Fatal("reader exposed an incomplete provider generation")
		}
		// Different display labels may legitimately refer to one node.
		alias := s
		alias.Profiles = []Profile{{Members: []int{0}}, {Members: []int{0}}}
		if got, err := alias.ProviderNodes(dir); err != nil || len(got) != 1 {
			t.Fatal("valid shared node was refused", err)
		}
	}
}

func TestFailedStageRetainsProvider(t *testing.T) {
	dir := t.TempDir()
	s, err := Parse([]byte(nativeExample))
	if err != nil || s.Stage(dir) != nil {
		t.Fatal("original generation", err)
	}
	next, err := Parse([]byte(nativeExample))
	if err != nil {
		t.Fatal(err)
	}
	next.Provider = s.Provider
	if err := next.Stage(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("unexpected success writing to a missing directory")
	}
	if next.Provider != s.Provider || len(next.Nodes) != 1 || len(next.Profiles[0].XrayJSON) == 0 {
		t.Fatal("failed write replaced old reference or discarded retry data")
	}
	if old, err := next.ProviderNodes(dir); err != nil || len(old) != 1 {
		t.Fatal("original generation unreadable", err)
	}
	for _, invalid := range [][]int{nil, {-1}, {0, 1}} {
		next.Profiles[0].Members = invalid
		if err := next.Stage(dir); !errors.Is(err, ErrFormat) || next.Provider != s.Provider {
			t.Fatal("accepted missing member or changed current provider", err)
		}
	}
}

func TestXrayWSRejectsConflictingHosts(t *testing.T) {
	makeProfile := func(fields string) string {
		return strings.Replace(nativeExample, `"network":"tcp"`, `"network":"ws","wsSettings":{"path":"/ws",`+fields+`}`, 1)
	}
	good := makeProfile(`"headers":{"Host":"ws.invalid","host":"ws.invalid"}`)
	for _, fields := range []string{
		`"headers":{"Host":"one.invalid","host":"two.invalid"}`,
		`"headers":{"host":"two.invalid","Host":"one.invalid"}`,
		`"headers":{"Host":"one.invalid","Host":"two.invalid"}`,
		`"host":"one.invalid","host":"two.invalid"`,
		`"host":"one.invalid","headers":{"Host":"two.invalid"}`,
	} {
		bad := makeProfile(fields)
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrFormat) {
			t.Fatal("ambiguous WS host accepted", err)
		}
		s, err := Parse([]byte("[" + bad + "," + good + "]"))
		if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 1 || s.Skipped != 1 {
			t.Fatal("ambiguous profile changed a valid sibling", err)
		}
		exits, err := s.Profiles[0].NativeExits(s.Nodes)
		if err != nil || len(exits) != 1 || exits[0].Node.WS.Headers["Host"] != "ws.invalid" {
			t.Fatal("canonical WebSocket destination lost", err)
		}
	}
}
