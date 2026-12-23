package keenetic

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestHomeAndSelectedPlans(t *testing.T) {
	host := netip.MustParseAddr("192.168.9.21")
	for _, mode := range []string{"tun", "tproxy"} {
		for _, scope := range []string{"home", "selected", "client"} {
			p := &networkPolicy{mode: mode, scope: scope, sample: host}
			tr := &Trial{scope: "192.168.9.0/24", policy: p, profiles: true}
			if scope == "selected" {
				p.sources = []string{"02:00:00:00:00:21", "02:00:00:00:00:22"}
			}
			if scope == "client" {
				tr.client = host
				p.sources = []string{"02:00:00:00:00:21"}
			}
			if !tr.validNetwork() {
				t.Fatal(mode, scope)
			}
			if _, e := tr.Forward(context.Background()); e == nil {
				t.Fatal("promoted to legacy home")
			}
			jumps := 0
			for _, op := range tr.plan() {
				line := op.add
				if strings.Contains(line, "PREROUTING") {
					if !strings.Contains(line, "-i br0 -s "+tr.source()+" ") || !strings.Contains(line, "--match-set "+gate+" src") {
						t.Fatal(line)
					}
					if scope != "home" && !strings.Contains(line, "--mac-source "+p.sources[jumps]) {
						t.Fatal(line)
					}
					jumps++
				}
				if strings.Contains(line, "-j TPROXY") && mode != "tproxy" || strings.Contains(line, "-j MARK") && mode != "tun" {
					t.Fatal(mode, line)
				}
				if strings.Contains(line, "-j TPROXY") || strings.Contains(line, "-j MARK") {
					if !strings.Contains(line, lease) {
						t.Fatal(line)
					}
				}
			}
			if jumps != max(len(p.sources), 1) {
				t.Fatal(jumps)
			}
			if scope != "home" {
				p.sources = nil
				if tr.validNetwork() {
					t.Fatal("empty list widened to home")
				}
				p.sources = []string{"invalid"}
				if tr.validNetwork() {
					t.Fatal("unvalidated input")
				}
			}
		}
	}
}
func TestHomeOnlyDevices(t *testing.T) {
	h := netip.MustParsePrefix("192.168.9.1/24")
	raw := "host:\n mac: 02:00:00:00:00:03\n ip: 192.168.9.3\n active: yes\n description: Phone\nhost:\n mac: 02:00:00:00:00:04\n ip: 192.168.10.4\n active: yes\nhost:\n mac: 02:00:00:00:00:05\n ip: 192.168.9.5\n active: no\n"
	arp := "192.168.9.2 0x1 0x2 02:00:00:00:00:02 * br0\n192.168.9.1 0x1 0x2 02:00:00:00:00:01 * br0\n192.168.9.3 0x1 0x2 02:00:00:00:00:03 * br0"
	ds := parseDevices(h, raw, arp)
	if len(ds) != 2 || ds[0].IP != "192.168.9.2" || ds[1].Name != "Phone" {
		t.Fatal(ds)
	}
}
