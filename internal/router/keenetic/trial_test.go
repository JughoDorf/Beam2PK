package keenetic

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestSingleClientTrial(t *testing.T) {
	home := &Trial{scope: "192.168.9.0/24"}
	home.UseProfiles()
	for _, invalid := range []string{"192.168.9.0", "192.168.9.255", "192.168.8.11", "::1", "127.0.0.1"} {
		if got, err := home.ForClient(netip.MustParseAddr(invalid)); err == nil || got != nil {
			t.Fatal("invalid source admitted", invalid)
		}
	}
	one, err := home.ForClient(netip.MustParseAddr("192.168.9.21"))
	if err != nil || !one.Profiles() || one.source() != "192.168.9.21/32" || home.source() != home.scope || one.scope != home.scope {
		t.Fatal("trial must preserve the bridge scope and original plan")
	}
	ops := one.plan()
	jump := ops[len(ops)-1]
	for _, cmd := range []string{jump.add, jump.undo} {
		if !strings.Contains(cmd, "-i br0 -s 192.168.9.21/32 -m set --match-set "+gate+" src") {
			t.Fatal("wrong jump", cmd)
		}
	}
	if _, err := one.Forward(context.Background()); err != ErrConflict {
		t.Fatal("unlimited client trial")
	}
}

func TestRollbackAtEveryStep(t *testing.T) {
	a := Trial{scope: "192.168.9.0/24"}
	ops := a.plan()
	for fail := 0; fail <= len(ops); fail++ {
		var calls []string
		n := 0
		a.run = func(cmd string) (string, error) {
			n++
			if n <= 4 {
				return "", nil
			}
			if n == 5+fail && fail != len(ops) {
				return "", errors.New("fail")
			}
			calls = append(calls, cmd)
			return "", nil
		}
		entered := false
		e := a.apply(context.Background(), false, func() error { entered = true; return ErrCheck })
		if e == nil || entered != (fail == len(ops)) {
			t.Fatal(fail)
		}
		var want []string
		for i := 0; i < fail; i++ {
			want = append(want, ops[i].add)
		}
		for i := fail - 1; i >= 0; i-- {
			want = append(want, ops[i].undo)
		}
		want = append(want, "ip -4 rule show", "ip -4 route show table "+table, "iptables -t mangle -S", "ipset list -n")
		if !slices.Equal(calls, want) {
			t.Fatal(fail, calls)
		}
	}
	if !strings.Contains(ops[len(ops)-1].add, "-i br0 -s "+a.scope+" -m set --match-set "+gate+" src") {
		t.Fatal("unscoped jump")
	}
	for _, op := range ops {
		if strings.Contains(op.add, "-j TPROXY") && !strings.Contains(op.add, "--match-set "+lease+" src") {
			t.Fatal("missing second gate")
		}
	}
}
func TestCaptureScopeDoesNotIgnoreSecondFamily(t *testing.T) {
	v4 := &net.IPNet{IP: net.IPv4(192, 168, 9, 1), Mask: net.CIDRMask(24, 32)}
	for _, addr := range []string{"fe80::1", "fd00::1", "2001:db8::1"} {
		v6 := &net.IPNet{IP: net.ParseIP(addr), Mask: net.CIDRMask(64, 128)}
		for _, list := range [][]net.Addr{{v4, v6}, {v6, v4}} {
			scope, err := captureScope(list)
			if addr == "fe80::1" {
				if err != nil || scope != "192.168.9.0/24" {
					t.Fatal("link-local changed the home scope", err)
				}
			} else if !errors.Is(err, ErrHomeIPv6) || !errors.Is(err, ErrConflict) || scope != "" {
				t.Fatal("mixed bridge admitted", addr, scope, err)
			}
		}
	}
}

func TestTimeoutAfterKernelWriteRequiresCleanSnapshot(t *testing.T) {
	for _, mode := range []string{"tun", "tproxy"} {
		tr := tproxyFixture(0)
		tr.policy.mode = mode
		var uncertain, inspected bool
		tr.run = func(cmd string) (string, error) {
			switch {
			case strings.HasPrefix(cmd, "ip -4 rule add "):
				uncertain = true
				return "", context.DeadlineExceeded
			case strings.HasPrefix(cmd, "ip -4 rule del "):
				t.Fatal("deleted an unacknowledged rule")
			case uncertain && cmd == "ip -4 rule show":
				inspected = true
				return table + ": from all lookup " + table, nil
			}
			return "", nil
		}
		if err := tr.apply(t.Context(), false, func() error {
			t.Fatal("admitted a partial plan")
			return nil
		}); !errors.Is(err, ErrCleanup) || !inspected {
			t.Fatal(mode, "partial plan was not reported", err)
		}
	}
}

func TestConflictAndCounters(t *testing.T) {
	a := Trial{run: func(line string) (string, error) {
		if strings.Contains(line, "rule show") {
			return "218: from all lookup 99", nil
		}
		if strings.Contains(line, "-nvx") {
			return "4 124 TPROXY tcp --\n11 239 TPROXY udp --", nil
		}
		t.Fatal("unexpected write", line)
		return "", nil
	}}
	if a.conflicts() != ErrConflict {
		t.Fatal("priority collision")
	}
	if tcp, udp, ok := a.counts(); !ok || tcp != 4 || udp != 11 {
		t.Fatal(tcp, udp, ok)
	}
}

func TestNoImplicitRussia(t *testing.T) {
	a := Trial{ruFile: "optional", scope: "192.168.9.0/24"}
	a.UseProfiles()
	found := false
	for _, op := range a.plan() {
		if strings.Contains(op.add, ruSet) {
			t.Fatal("country exception")
		}
		if strings.Contains(op.add, "192.168.0.0/16 -j RETURN") {
			found = true
		}
	}
	if !found {
		t.Fatal("LAN exclusion")
	}
}

func TestTProxyCounterIntegrity(t *testing.T) {
	const valid = "   0\t128 TPROXY udp -- * *\n 18446744073709551615 999 TPROXY tcp -- * *"
	tr := Trial{run: func(string) (string, error) { return valid, nil }}
	if tcp, udp, ok := tr.counts(); !ok || tcp != ^uint64(0) || udp != 0 {
		t.Fatal(tcp, udp, ok)
	}
	for _, row := range []string{"1 1 TPROXY tcp", "1 0 TPROXY udp", "0 9 TPROXY", "9 1 TPROXY all", "-1 10 TPROXY tcp"} {
		tr.run = func(string) (string, error) { return valid + "\n" + row, nil }
		if _, _, ok := tr.counts(); ok {
			t.Fatalf("unexpected extra counter %q", row)
		}
	}
}
