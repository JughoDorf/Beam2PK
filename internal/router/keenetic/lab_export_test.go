package keenetic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"beam2pk/internal/probe"
)

// TestExportLabRules never executes commands. Only an explicit absolute,
// previously unused directory gets files. No device discovery or live Trial.
func TestExportLabRules(t *testing.T) {
	dir := os.Getenv("BEAM2PK_LAB_RULES")
	if dir == "" {
		t.Skip("set BEAM2PK_LAB_RULES to a new absolute directory for the isolated guest")
	}
	if !filepath.IsAbs(dir) || filepath.VolumeName(dir) != "" && strings.HasPrefix(dir, `\\`) {
		t.Fatal("expected a local absolute directory")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"tproxy", "tun"} {
		for _, scope := range []string{"home", "selected"} {
			p := &networkPolicy{mode: mode, scope: scope, sample: netip.MustParseAddr("192.168.9.21")}
			if scope == "selected" {
				p.sources = []string{"02:00:00:00:00:21"}
			}
			tr := &Trial{scope: "192.168.9.0/24", profiles: true, policy: p}
			if !tr.validNetwork() || tr.shareTUN() || tr.ruFile != "" {
				t.Fatal("invalid isolated network fixture")
			}
			exportLabPair(t, dir, mode+"-"+scope, tr)
			if mode == "tun" && scope == "home" {
				tr.sharing = true
				exportLabPair(t, dir, "tun-share", tr)
				for _, strict := range []bool{true, false} {
					ops := sharePolicy("ppp0", strict)
					up, down := isolatedLabHeader, isolatedLabHeader
					for i, op := range ops {
						up += op.add + "\n"
						down += ops[len(ops)-1-i].undo + "\n"
					}
					name := "wg-full"
					if strict {
						name = "wg-smart"
					}
					for suffix, data := range map[string]string{"up": up, "down": down} {
						if err := os.WriteFile(filepath.Join(dir, name+"-"+suffix+".sh"), []byte(data), 0700); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
		}
	}
	t.Logf("export only, TProxy port %d, TUN %s, ipset lease %s", probe.TrialPort, probe.TUNName, LeaseTime)
}

// Require all markers before inspecting or writing any network object.
// The VM has no uplink. The harness must never mount user or router data.
const isolatedLabHeader = `#!/bin/sh
set -eu
[ -f /beam-lab-isolated ] && [ ! -L /beam-lab-isolated ] || exit 78
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = aarch64 ] || exit 78
case " $(cat /proc/cmdline) " in *" beam.lab=isolated "*) ;; *) exit 78 ;; esac
tr '\000' '\n' </sys/firmware/devicetree/base/compatible | grep -Fxq 'linux,dummy-virt' || exit 78
[ "$(ip -4 -o addr show dev br0 | awk '{print $4}')" = 192.168.9.1/24 ] || exit 78
umask 077
state=/tmp/.beam-lab-rules
`

func exportLabPair(t *testing.T, dir, tag string, tr *Trial) {
	t.Helper()
	// The production plan already pairs each mutation with its exact undo.
	// Capture the supplementary checks, writes and flushes from the same
	// implementation used by the watchdog. No call to execute is possible.
	ops := tr.plan()
	var lines []string
	tr.run = func(line string) (string, error) {
		if strings.HasPrefix(line, "ip -4 route get ") {
			lines = append(lines, line+" | grep -F 'dev "+probe.TUNName+" '")
			return "192.0.2.8 dev " + probe.TUNName + " table 218", nil
		}
		lines = append(lines, line)
		return "", nil
	}
	f := &Forward{t: tr}
	if err := tr.checkHooks(); err != nil {
		t.Fatal(err)
	}
	checks := strings.Join(lines, "\n") + "\n"
	lines = nil
	if err := f.renewSets(true, tr.sampleAddr()); err != nil {
		t.Fatal(err)
	}
	initial := strings.Join(lines, "\n") + "\n"
	lines = nil
	if err := f.renewSets(false, tr.sampleAddr()); err != nil {
		t.Fatal(err)
	}
	renew := strings.Join(lines, "\n") + "\n"
	lines = nil
	tr.closeGates()
	if len(lines) != 2 || len(ops) == 0 {
		t.Fatal("missing packet gate cleanup")
	}

	// Track the successful prefix, including on an interrupted install.
	// Close both gates before deleting hooks, without flushing host chains.
	var cleanup strings.Builder
	cleanup.WriteString("release() {\n  failed=0\n")
	fmt.Fprintf(&cleanup, "  if [ \"$done_count\" -eq %d ]; then\n", len(ops))
	for _, line := range lines {
		fmt.Fprintf(&cleanup, "    %s || failed=1\n", line)
	}
	cleanup.WriteString("  fi\n")
	for i := len(ops) - 1; i >= 0; i-- {
		cmd := ops[i].undo
		if tr.isTUN() && strings.HasPrefix(cmd, "ip -4 route del ") {
			// A stopped core may have already removed its virtual interface.
			cmd = "[ ! -e /sys/class/net/" + probe.TUNName + " ] || " + cmd
		}
		fmt.Fprintf(&cleanup, "  if [ \"$done_count\" -ge %d ]; then %s || failed=1; fi\n", i+1, cmd)
	}
	cleanup.WriteString(`  [ "$failed" -eq 0 ] || return 1
  rm -f "$owned"
  rmdir "$state"
}
`)
	header := isolatedLabHeader + "owned=$state/" + tag + "\n" + cleanup.String()
	var up strings.Builder
	up.WriteString(header)
	if tr.isTUN() {
		fmt.Fprintf(&up, "[ -e /sys/class/net/%s ] || exit 78\n", probe.TUNName)
	}
	up.WriteString(`if [ "$#" -eq 1 ] && [ "$1" = renew ]; then
  [ -f "$owned" ] || exit 78
`)
	up.WriteString(checks)
	up.WriteString(renew)
	up.WriteString(`  exit 0
fi
[ "$#" -eq 0 ] || exit 64
mkdir "$state"
done_count=0
trap 'release' EXIT
trap 'exit 1' HUP INT TERM
`)
	for i, op := range ops {
		fmt.Fprintf(&up, "%s\ndone_count=%d\n", op.add, i+1)
	}
	up.WriteString(checks)
	up.WriteString(initial)
	up.WriteString(": >\"$owned\"\ntrap - EXIT HUP INT TERM\n")
	down := header + fmt.Sprintf(`[ "$#" -eq 0 ] || exit 64
[ -f "$owned" ] || exit 78
done_count=%d
release
`, len(ops))
	for suffix, data := range map[string]string{"up": up.String(), "down": down} {
		path := filepath.Join(dir, tag+"-"+suffix+".sh")
		if err := os.WriteFile(path, []byte(data), 0700); err != nil {
			t.Fatal(err)
		}
	}
}
