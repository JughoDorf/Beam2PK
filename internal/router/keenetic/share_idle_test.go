package keenetic

import (
	"strings"
	"testing"
)

func TestShareIdleMissingTUNSets(t *testing.T) {
	const hopper = "iptables v1.4.21: Set b2pk_trial_gate doesn't exist.\n\nTry `iptables -h' or 'iptables --help' for more information.\n"
	check := checkKey(shareTUNAccept())
	for _, name := range []string{gate, lease} {
		diag := []byte(strings.Replace(hopper, gate, name, 1))
		if !missingShareCheck(check, 2, diag) {
			t.Fatal("idle set not recognized", name)
		}
		for _, strict := range []bool{false, true} {
			m := newWANFixture(t, strict)
			for _, op := range sharePolicy(m.route, strict) {
				if missingShareCheck(checkKey(op), 2, diag) {
					t.Fatal("masked a non-TUN error", op)
				}
			}
			run := m.s.command
			m.s.command = func(line string) (string, error) {
				if line == check {
					if missingShareCheck(line, 2, diag) {
						return "", errNoShareRule
					}
					return "", ErrShare
				}
				return run(line)
			}
			if e := m.s.rememberWAN(m.route); e != nil {
				t.Fatal(e)
			}
			if e := m.s.restore(); e != nil || !m.up || !m.s.rulesPresent(m.route) || m.rules[check] {
				t.Fatal("rebuild with idle TUN failed", strict, e)
			}
			changes := m.changes
			if e := m.s.restore(); e != nil || m.changes != changes {
				t.Fatal("repeat changed working rules", e)
			}
		}
	}
	for _, d := range []string{"", "xtables lock", "iptables v1.4.21: Bad argument", strings.Replace(hopper, gate, "foreign", 1), hopper + "another error"} {
		if missingShareCheck(check, 2, []byte(d)) {
			t.Fatal("masked unrelated failure", d)
		}
	}
	if missingShareCheck(check, 4, []byte(hopper)) || missingShareCheck(shareTUNAccept().undo, 2, []byte(hopper)) {
		t.Fatal("wrong status or operation")
	}
}

func TestShareIdleHopperNAT(t *testing.T) {
	const diagnostic = "iptables: No chain/target/match by that name.\n"
	const head = "-P POSTROUTING ACCEPT"
	const row = "-A POSTROUTING -s " + shareCIDR + " -o ppp0 -j MASQUERADE"
	const other = "-A POSTROUTING -s 192.168.0.0/24 -o ppp0 -j MASQUERADE"
	line := shareNATPrefix + "ppp0 -j MASQUERADE"
	for _, op := range sharePolicy("ppp0", false) {
		if ambiguousShareNAT(checkKey(op), 1, []byte(diagnostic)) != (checkKey(op) == line) {
			t.Fatal(op)
		}
	}
	if ambiguousShareNAT(line, 2, []byte(diagnostic)) || ambiguousShareNAT(line, 1, []byte("xtables lock")) ||
		ambiguousShareNAT(shareNATPrefix+"br0 -j MASQUERADE", 1, []byte(diagnostic)) {
		t.Fatal("unrelated failure")
	}
	for in, want := range map[string]error{
		"": ErrShare, head: errNoShareRule, head + "\n" + other: errNoShareRule,
		head + "\n" + row: nil, head + "\n" + row + "\n" + row: ErrShare,
		head + "\n" + strings.Replace(row, "ppp0", "eth3", 1): ErrShare,
		head + "\n-A INPUT -j ACCEPT":                         ErrShare,
	} {
		if err := checkListedShareNAT(line, in); err != want {
			t.Fatal(in, err)
		}
	}
	for _, strict := range []bool{false, true} {
		for _, failed := range []bool{false, true} {
			m := newWANFixture(t, strict)
			run := m.s.command
			m.s.command = func(cmd string) (string, error) {
				switch cmd {
				case line:
					return "", errCheckShareNAT
				case shareNATList:
					if failed {
						return "", ErrShare
					}
					if m.rules[line] {
						return head + "\n" + other + "\n" + row, nil
					}
					return head + "\n" + other, nil
				}
				return run(cmd)
			}
			if e := m.s.rememberWAN(m.route); e != nil {
				t.Fatal(e)
			}
			e := m.s.restore()
			if failed {
				if e == nil || m.up {
					t.Fatal("accepted unknown NAT state")
				}
				continue
			}
			if e != nil || !m.up || m.rules[line] == strict || !m.s.rulesPresent(m.route) {
				t.Fatal("incorrect NAT state", strict, e)
			}
			n := m.changes
			if m.s.restore() != nil || n != m.changes {
				t.Fatal("changed a working peer")
			}
		}
	}
}
