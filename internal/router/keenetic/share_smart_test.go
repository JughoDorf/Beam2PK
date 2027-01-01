package keenetic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"beam2pk/internal/probe"
)

func TestGuardAndFullRecovery(t *testing.T) {
	if shareCIDR != probe.SmartSource {
		t.Fatal("wrong source")
	}
	s := &Sharing{dir: t.TempDir()}
	present := map[string]bool{}
	set := func(op stage) string { return strings.Replace(op.undo, " -D ", " -C ", 1) }
	s.command = func(q string) (string, error) {
		if present[q] {
			return "", nil
		}
		return "", errNoShareRule
	}
	const wan = "wwan0"
	for _, op := range sharePolicy(wan, false) {
		present[set(op)] = true
	}
	if s.Guarded() || !s.rulesPresent(wan) {
		t.Fatal("legacy policy changed")
	}
	if s.marker(true) != nil || !s.Guarded() || s.rulesPresent(wan) {
		t.Fatal("stale direct paths included")
	}
	fresh := &Sharing{dir: s.dir, command: s.command}
	if !fresh.Guarded() {
		t.Fatal("marker not restored on boot")
	}
	clear(present)
	for _, op := range sharePolicy(wan, true) {
		if strings.Contains(op.add, "MASQUERADE") || strings.Contains(op.add, " -o "+wan+" -j ACCEPT") {
			t.Fatal("direct path", op)
		}
		present[set(op)] = true
	}
	if !fresh.rulesPresent(wan) {
		t.Fatal("missing strict guard")
	}
	for _, op := range sharePolicy(wan, false) {
		if uniqueShareRule(op) {
			present[set(op)] = true
			if fresh.rulesPresent(wan) {
				t.Fatal("stale rules")
			}
			delete(present, set(op))
		}
	}
	if fresh.marker(false) != nil || fresh.Guarded() || fresh.rulesPresent(wan) {
		t.Fatal("stale guard")
	}
	if _, e := os.Stat(filepath.Join(s.dir, peerFile)); !os.IsNotExist(e) {
		t.Fatal("peer file touched")
	}
}
