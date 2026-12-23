package keenetic

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirect(t *testing.T) {
	var buf strings.Builder
	if directEntries([]byte("192.0.2.0/24\n2001:db8::/32\n"), &buf) != nil || buf.String() != "add "+ruSet+" 192.0.2.0/24\n" {
		t.Fatal("IPv4 filter")
	}
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/8", "192.0.2.1/24", "flush", "192.0.2.0/24\ndestroy all"} {
		if directEntries([]byte(bad), &buf) == nil {
			t.Fatal("invalid address")
		}
	}
	path := filepath.Join(t.TempDir(), "list")
	os.WriteFile(path, []byte("192.0.2.0/24"), 0600)
	if restoreDirect(context.Background(), path) != errIPList {
		t.Fatal("unverified list")
	}
	var calls []string
	a := Trial{ruFile: path, run: func(line string) (string, error) { calls = append(calls, line); return "", nil }, loadDirect: func(context.Context, string) error { return errIPList }}
	if a.apply(context.Background(), false, nil) != errIPList {
		t.Fatal("load failure")
	}
	all := strings.Join(calls, "\n")
	if strings.Contains(all, "-I PREROUTING") || !strings.Contains(all, "ipset destroy "+ruSet) {
		t.Fatal("unsafe rollback")
	}
	all = ""
	for _, op := range a.plan() {
		all += op.add + "\n"
	}
	pos := strings.Index(all, "--match-set "+ruSet+" dst -j RETURN")
	if pos < 0 || pos >= strings.Index(all, "-j TPROXY") {
		t.Fatal("early direct")
	}
}
