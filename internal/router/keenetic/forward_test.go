package keenetic

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/probe"
)

func TestForwardCloseVerifiesFailedRemoval(t *testing.T) {
	for _, tc := range []struct {
		name, fail, read, output string
		readErr, want            error
	}{
		{"firmware removed hook", "iptables -t filter -D", "", "", nil, nil},
		{"gate already gone", "ipset flush " + gate, "", "", nil, nil},
		{"TUN hook remains", "ip -4 route del", "iptables -t nat -S POSTROUTING", "-o " + probe.TUNName, nil, ErrCleanup},
		{"rule remains", "iptables -t filter -D", "iptables -t mangle -S", "-j " + chain, nil, ErrCleanup},
		{"set remains", "ipset destroy " + lease, "ipset list -n", lease, nil, ErrCleanup},
		{"read failed", "iptables -t filter -D", "ipset list -n", "", errors.New("read failed"), ErrCleanup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &Trial{scope: "192.168.9.0/24", profiles: true, tunMAC: "02:00:00:00:00:21", client: netip.MustParseAddr("192.168.9.21")}
			removed, checked, failed := false, false, false
			tr.run = func(cmd string) (string, error) {
				if strings.HasPrefix(cmd, tc.fail) {
					failed = true
					return "", errors.New("missing")
				}
				if cmd == "ipset destroy "+gate {
					removed = true
				}
				if cmd == tc.read || cmd == "ipset list -n" {
					if !removed {
						t.Fatal("verified before the last cleanup attempt", cmd)
					}
					checked = true
					return tc.output, tc.readErr
				}
				return "", nil
			}
			f := Forward{t: tr}
			if got := f.Close(); got != tc.want || !failed || !checked || f.Valid() {
				t.Fatal("close", got, "failed", failed, "checked", checked)
			}
			if got := f.Close(); got != tc.want {
				t.Fatal("repeat close", got)
			}
		})
	}
}

func TestForwardSafety(t *testing.T) {
	for _, fail := range []string{"", "ipset -exist add " + gate, "ipset -exist add " + lease, "-nvx"} {
		var seq []string
		tornDown := false
		tr := &Trial{scope: "192.168.9.0/24"}
		tr.run = func(cmd string) (string, error) {
			seq = append(seq, cmd)
			if cmd == "ipset destroy "+gate {
				tornDown = true
			}
			if len(seq) <= 4 || tornDown {
				return "", nil
			}
			if fail != "" && strings.Contains(cmd, fail) {
				return "", errors.New("fail")
			}
			switch {
			case strings.Contains(cmd, "-nvx"):
				return "1 5 TPROXY tcp\n4 1 TPROXY udp", nil
			case strings.Contains(cmd, "-S"):
				return "-j " + chain, nil
			case strings.Contains(cmd, "route show"):
				return "local default dev lo", nil
			case strings.Contains(cmd, "rule show"):
				return "fwmark " + mark + " lookup " + table, nil
			}
			return "", nil
		}
		f, err := tr.forward(context.Background())
		if fail != "" {
			if err == nil || f != nil || seq[len(seq)-1] != "ipset destroy "+gate {
				t.Fatal("failed rollback", fail)
			}
			continue
		}
		if err != nil || !f.Valid() {
			t.Fatal("not active", err)
		}
		if f.extend(false) != nil {
			t.Fatal("renewal")
		}
		f.until = time.Now().Add(-time.Second)
		if f.Renew() != ErrExpired {
			t.Fatal("reactivated after expiry")
		}
		i := len(seq)
		if f.Close() != nil || seq[i] != "ipset flush "+gate || seq[i+1] != "ipset flush "+lease || !strings.HasPrefix(seq[i+2], "iptables -t mangle -D PREROUTING") {
			t.Fatal("unsafe cleanup order")
		}
		i = len(seq)
		f.Close()
		if len(seq) != i {
			t.Fatal("repeated cleanup")
		}
	}
}

func TestTUNRenewOnlySamePhone(t *testing.T) {
	addr := netip.MustParseAddr("192.168.9.21")
	tr := &Trial{profiles: true, scope: "192.168.9.0/24"}
	if _, e := tr.ForwardTUN(context.Background()); e != ErrConflict {
		t.Fatal("bridge admitted")
	}
	tr.client = addr
	if _, e := tr.ForwardTUN(context.Background()); e != ErrConflict {
		t.Fatal("no MAC")
	}
	tr.tunMAC = "02:00:00:00:00:21"
	var added, checked int
	fail := ""
	tr.run = func(cmd string) (string, error) {
		switch {
		case strings.HasPrefix(cmd, "ipset -exist add "):
			if !strings.HasSuffix(cmd, " 192.168.9.21/32 timeout 32") {
				t.Fatal(cmd)
			}
			added++
		case strings.HasPrefix(cmd, "ipset test "):
			if !strings.HasSuffix(cmd, " 192.168.9.21") {
				t.Fatal(cmd)
			}
			checked++
			if fail != "" && strings.Contains(cmd, fail) {
				return "", ErrExpired
			}
		default:
			t.Fatal(cmd)
		}
		return "", nil
	}
	f := Forward{t: tr}
	if f.renewSets(true, addr) != nil || added != 2 || !f.Valid() {
		t.Fatal("initial")
	}
	if f.renewSets(false, addr) != nil || checked != 2 || added != 4 {
		t.Fatal("renewal")
	}
	if f.renewSets(false, addr.Next()) != ErrConflict {
		t.Fatal("wrong member")
	}
	for _, name := range []string{lease, gate} {
		fail = name
		if f.renewSets(false, addr) != ErrExpired || added != 4 {
			t.Fatal("revived expired gate")
		}
	}
	fail = ""
	f.until = time.Now().Add(-time.Second)
	if f.renewSets(false, addr) != ErrExpired || added != 4 {
		t.Fatal("revived expired lease")
	}
	tr.client = netip.Addr{}
	if f.renewSets(true, addr) != ErrConflict || added != 4 {
		t.Fatal("lost address")
	}
}
