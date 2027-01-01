//go:build linux && arm64

package web

import (
	"bytes"
	"os"
	"testing"

	"beam2pk/internal/router/keenetic"
)

// Only run inside the disposable ARM guest. Read the actual bridge,
// executable files and device node without starting either engine.
func TestOfflineGuestRecommendation(t *testing.T) {
	want := os.Getenv("BEAM2PK_GUEST_MODE")
	if want == "" {
		t.Skip("offline guest only")
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || !bytes.Contains(cmdline, []byte("beam.lab=isolated")) {
		t.Fatal("expected an isolated guest")
	}
	if _, err := os.Stat("/beam-lab-isolated"); err != nil {
		t.Fatal(err)
	}
	trial, err := keenetic.NewPanel()
	if err != nil {
		t.Fatal(err)
	}
	trial.UseProfiles()
	for _, mihomo := range []bool{false, true} {
		p := planForDevice(trial, mihomo)
		got := p.Mode
		if got == "" && len(p.Blocked) == 2 {
			got = "blocked"
		}
		if got != want || p.Engine != profileEngine(mihomo) {
			t.Fatalf("want %s, got %+v", want, p)
		}
		t.Logf("LAB_AUTO %s %s", p.Engine, got)
	}
}
