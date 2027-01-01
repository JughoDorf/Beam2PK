package keenetic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// No commands leave this map. Preserve order-sensitive down/up transitions.
type wanFixture struct {
	up      bool
	route   string
	fault   string
	changes int
	rules   map[string]bool
	s       *Sharing
}

func checkKey(op stage) string { return strings.Replace(op.undo, " -D ", " -C ", 1) }

func newWANFixture(t *testing.T, strict bool) *wanFixture {
	t.Helper()
	dir := t.TempDir()
	m := &wanFixture{route: "ppp0", rules: map[string]bool{}}
	s := &Sharing{dir: dir, binding: filepath.Join(dir, "active")}
	m.s = s
	if strict && s.marker(true) != nil {
		t.Fatal("guard")
	}
	s.linkUp = func() bool { return m.up }
	s.discover = func() (shareUplink, error) {
		if m.route == "" {
			return shareUplink{}, errNoWAN
		}
		return shareUplink{name: m.route}, nil
	}
	s.command = func(line string) (string, error) {
		if m.fault != "" && strings.Contains(line, m.fault) {
			return "", ErrShare
		}
		switch line {
		case "ip link set b2wg0 down":
			m.up = false
		case "ip link set b2wg0 up":
			m.up = true
		default:
			if !strings.HasPrefix(line, "iptables -t ") {
				t.Fatalf("unexpected command %q", line)
			}
			if strings.Contains(line, " -C ") {
				if m.rules[line] {
					return "", nil
				}
				return "", errNoShareRule
			}
			if m.up {
				t.Fatal("changed filter with peer enabled")
			}
			switch {
			case strings.Contains(line, " -I "):
				k := strings.Replace(strings.Replace(line, " -I ", " -C ", 1), " 1 ", " ", 1)
				if m.rules[k] {
					t.Fatalf("duplicate %q", k)
				}
				m.rules[k] = true
			case strings.Contains(line, " -D "):
				k := strings.Replace(line, " -D ", " -C ", 1)
				if !m.rules[k] {
					t.Fatalf("unexpected deletion %q", line)
				}
				delete(m.rules, k)
			default:
				t.Fatalf("unexpected filter mutation %s", line)
			}
		}
		m.changes++
		return "", nil
	}
	return m
}

func TestWANRebind(t *testing.T) {
	for _, strict := range []bool{false, true} {
		m := newWANFixture(t, strict)
		s := m.s
		if e := s.restore(); e != nil || !m.up || !s.rulesPresent("ppp0") {
			t.Fatal("initial", e)
		}
		// Stable WAN: leave the interface, permissions and files untouched.
		prev := m.changes
		fi, _ := os.Stat(s.binding)
		if s.restore() != nil || m.changes != prev {
			t.Fatal("unnecessary restart")
		}
		if after, e := os.Stat(s.binding); e != nil || !os.SameFile(fi, after) {
			t.Fatal("unnecessary state write")
		}
		m.rules[checkKey(shareTUNAccept())] = true
		foreign := "iptables -t filter -C INPUT -i usb2 -p udp --dport 51827 -j ACCEPT"
		m.rules[foreign] = true
		m.route = "eth2.7"
		if _, e := s.currentWAN(); e != errChangedWAN {
			t.Fatal("stale status")
		}
		if e := s.restore(); e != nil || !m.up || !s.rulesPresent(m.route) {
			t.Fatal("rebind", e)
		}
		if !m.rules[foreign] || !m.rules[checkKey(shareTUNAccept())] {
			t.Fatal("unrelated or TUN rule lost")
		}
		for line := range m.rules {
			if strings.Contains(line, "ppp0") || strict && (strings.Contains(line, "MASQUERADE") || strings.Contains(line, " -o eth2.7 -j ACCEPT")) {
				t.Fatal("old or forbidden permission", line)
			}
		}
		if !m.rules["iptables -t filter -C INPUT -i eth2.7 -p udp --dport 51828 -j ACCEPT"] {
			t.Fatal("wrong ingress")
		}
		// A new NDM process reads the old binding even after losing the WAN.
		fresh := &Sharing{dir: s.dir, binding: s.binding, command: s.command, discover: s.discover, linkUp: s.linkUp}
		m.route = ""
		if e := fresh.restore(); e != nil || m.up || len(m.rules) != 2 {
			t.Fatal("WAN loss", e, len(m.rules))
		}
		if st := s.Status(false); st.Ready || !st.PathUnknown || st.WAN != "" {
			t.Fatal("false ready", st)
		}
		m.route = "wwan0"
		if e := fresh.restore(); e != nil || !m.up || !s.rulesPresent("wwan0") {
			t.Fatal("WAN recovery", e)
		}
		if u, e := s.currentWAN(); e != nil || u.name != "wwan0" {
			t.Fatal("main process stale", e)
		}
	}
}

func TestWANLegacyFlag(t *testing.T) {
	m := newWANFixture(t, false)
	s := m.s
	flag := filepath.Join(s.dir, "share-wan")
	for _, line := range []string{"", "ppp0\n", "auto\n", "br0\n", "ppp1\n", "auto\r\n", "auto\n\n", "auto\neth0\n"} {
		if e := os.WriteFile(flag, []byte(line), 0600); e != nil {
			t.Fatal(e)
		}
		legacy, enabled := shareFlag(s.dir)
		if enabled != (line == "auto\n" || line == "ppp0\n") || legacy != (line == "ppp0\n") {
			t.Fatal("flag", line)
		}
	}
	s.legacy = true
	for _, op := range sharePolicy("ppp0", false) {
		m.rules[checkKey(op)] = true
	}
	m.up = true
	if s.restore() != nil || m.changes != 0 {
		t.Fatal("legacy link bounced")
	}
	m.route = "wan0"
	if s.restore() != nil || !s.rulesPresent("wan0") {
		t.Fatal("legacy binding stuck")
	}
}

func TestWANInterruptedChange(t *testing.T) {
	for _, fault := range []string{" -D INPUT -i ppp0 ", " -I INPUT 1 -i eth1 ", " -C FORWARD -i b2wg0 ! -o ppp0 "} {
		m := newWANFixture(t, false)
		if m.s.restore() != nil {
			t.Fatal("initial")
		}
		m.route = "eth1"
		m.fault = fault
		if m.s.restore() == nil || m.up {
			t.Fatal("accepted incomplete change", fault)
		}
		m.fault = ""
		if e := m.s.restore(); e != nil || !m.up || !m.s.rulesPresent("eth1") {
			t.Fatal("not recovered", fault, e)
		}
	}
	m := newWANFixture(t, false)
	m.s.discover = func() (shareUplink, error) {
		name := m.route
		m.route = "usb0"
		return shareUplink{name: name}, nil
	}
	if m.s.restore() != nil || m.up || len(m.rules) != 0 {
		t.Fatal("switched during rebuild")
	}
	if m.s.restore() != nil || !m.up || !m.s.rulesPresent("usb0") {
		t.Fatal("next event")
	}
}

func TestWANRejectForeignOrInvalidState(t *testing.T) {
	m := newWANFixture(t, false)
	foreign := "iptables -t filter -C INPUT -i ppp0 -p udp --dport 51828 -j ACCEPT"
	m.rules[foreign] = true
	if m.s.restore() == nil || m.up || len(m.rules) != 1 || !m.rules[foreign] {
		t.Fatal("adopted foreign listener")
	}
	if e := os.WriteFile(m.s.binding, []byte("eth0 -j DROP\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if m.s.restore() == nil || m.up || len(m.rules) != 1 || !m.rules[foreign] {
		t.Fatal("untrusted binding")
	}
	if sharePolicy("eth+", false) != nil {
		t.Fatal("wildcard")
	}
}
