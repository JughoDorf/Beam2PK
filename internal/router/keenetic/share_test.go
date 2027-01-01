package keenetic

import (
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWireGuardClientIssue(t *testing.T) {
	var public string
	server := [32]byte{9}
	s := &Sharing{dir: t.TempDir(), server: base64.StdEncoding.EncodeToString(server[:])}
	s.binding = filepath.Join(s.dir, "binding")
	s.discover = func() (shareUplink, error) { return shareUplink{name: "eth2.2"}, nil }
	if s.rememberWAN("eth2.2") != nil {
		t.Fatal("binding")
	}
	var fail bool
	s.linkUp = func() bool { return true }
	s.command = func(line string) (string, error) {
		switch line {
		case "wg show b2wg0 public-key":
			return s.server, nil
		case "wg show b2wg0 listen-port":
			return "51828", nil
		case "wg show b2wg0 allowed-ips":
			if public == "" {
				return "", nil
			}
			return public + "\t" + shareCIDR, nil
		}
		if strings.HasPrefix(line, "iptables ") && strings.Contains(line, " -C ") {
			for _, op := range sharePolicy("eth2.2", false) {
				if strings.Replace(op.undo, " -D ", " -C ", 1) == line {
					return "", nil
				}
			}
			return "", errNoShareRule
		}
		if strings.HasPrefix(line, "wg set b2wg0 peer ") {
			fields := strings.Fields(line)
			if fields[5] == "remove" {
				public = ""
				return "", nil
			}
			if fail {
				return "", ErrShare
			}
			public = fields[4]
			return "", nil
		}
		t.Fatal("unexpected command")
		return "", ErrShare
	}
	if _, e := s.Create("localhost"); e != ErrEndpoint {
		t.Fatal("bad endpoint")
	}
	fail = true
	if _, e := s.Create("vpn.example.com"); e == nil {
		t.Fatal("ignored binding failure")
	}
	if _, e := os.Stat(filepath.Join(s.dir, peerFile)); !os.IsNotExist(e) {
		t.Fatal("orphaned")
	}
	fail = false
	cfg, e := s.Create("vpn.example.com")
	if e != nil || len(cfg) == 0 || public == "" {
		t.Fatal("issue failed")
	}
	defer clear(cfg)
	saved, _ := os.ReadFile(filepath.Join(s.dir, peerFile))
	if strings.Contains(string(saved), strings.Split(string(cfg), "\n")[1][13:]) || !strings.Contains(string(saved), public) {
		t.Fatal("bad public metadata")
	}
	if _, e = s.Create("vpn.example.com"); e != ErrTaken {
		t.Fatal("unexpected reissue")
	}
	other := public
	public = "different"
	if s.Revoke() == nil || public != "different" {
		t.Fatal("wrong peer removed")
	}
	public = other
	if s.Revoke() != nil || public != "" {
		t.Fatal("revoke failed")
	}
}
func TestShareCIDR(t *testing.T) {
	for _, r := range []string{"10.214.84.0/30 dev xx", "10.0.0.0/8 dev xx", "local 10.214.84.2 dev xx", "10.214.84.1 dev xx"} {
		if shareSubnetFree("default dev ppp0\n" + r) {
			t.Fatal(r)
		}
	}
	if !shareSubnetFree("default dev ppp0\n10.214.83.0/30 dev bmwg0\n192.168.1.0/24 dev br1") {
		t.Fatal("wrong subnet")
	}
}
func TestShareTUNScope(t *testing.T) {
	for _, scope := range []string{"home", "client", "selected"} {
		tr := &Trial{sharing: true, profiles: true, scope: "192.168.5.0/24", policy: &networkPolicy{mode: "tun", scope: scope, sample: netip.MustParseAddr("192.168.5.2")}}
		n := 0
		for _, o := range tr.plan() {
			if strings.Contains(o.add, shareDev) || strings.Contains(o.add, shareCIDR) {
				n++
				if !strings.Contains(o.add, shareCIDR) || !strings.Contains(o.undo, shareCIDR) {
					t.Fatal("unguarded source")
				}
				if strings.HasPrefix(o.add, "iptables") && !strings.Contains(o.add, gate) {
					t.Fatal("no gate")
				}
			}
		}
		if scope == "home" && n != 4 || scope != "home" && n != 0 {
			t.Fatal("wrong scope", scope, n)
		}
		if scope != "home" {
			continue
		}
		ops := 0
		tr.run = func(line string) (string, error) {
			if strings.Contains(line, " add ") && strings.Contains(line, shareCIDR+" timeout 32") {
				ops++
			}
			return "", nil
		}
		f := Forward{t: tr}
		if f.renewSets(true, tr.sampleAddr()) != nil || ops != 2 {
			t.Fatal("both timers required")
		}
		tr.run = func(line string) (string, error) {
			if strings.HasSuffix(line, sharePeer) {
				return "", ErrExpired
			}
			if strings.Contains(line, " add ") {
				t.Fatal("reopened after expiry")
			}
			return "", nil
		}
		if f.renewSets(false, tr.sampleAddr()) != ErrExpired {
			t.Fatal("expiry ignored")
		}
	}
}
func TestShareIsolation(t *testing.T) {
	var in, forward, wan, nat bool
	for _, op := range sharePolicy("ppp0", false) {
		if strings.Contains(op.add, "bmwg0") || strings.Contains(op.add, "br0") {
			t.Fatal("other interface")
		}
		if strings.Contains(op.add, " -i b2wg0 -j DROP") && strings.Contains(op.add, "INPUT") {
			in = true
		}
		if strings.Contains(op.add, "-i b2wg0 ! -o ppp0 -j DROP") {
			forward = true
		}
		if strings.Contains(op.add, "-i ppp0 -p udp --dport 51828 -j ACCEPT") {
			wan = true
		}
		if strings.Contains(op.add, "-s "+shareCIDR+" -o ppp0 -j MASQUERADE") {
			nat = true
		}
	}
	if !in || !forward || !wan || !nat {
		t.Fatal("missing protection")
	}
}
