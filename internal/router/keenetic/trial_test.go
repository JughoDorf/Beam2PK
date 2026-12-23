package keenetic

import (
	"context"
	"errors"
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
