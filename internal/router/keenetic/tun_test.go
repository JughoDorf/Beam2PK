package keenetic

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestClientTUNBoundaries(t *testing.T) {
	addr := netip.MustParseAddr("192.168.9.21")
	const mac = "02:00:00:00:00:21"
	row := addr.String() + " 0x1 0x2 " + mac + " * br0"
	if neighbour(row, addr) != mac {
		t.Fatal("valid neighbour")
	}
	for _, bad := range []string{"", row + "\n" + row, strings.Replace(row, "br0", "br1", 1), strings.Replace(row, mac, "ff:ff:ff:ff:ff:ff", 1), strings.Replace(row, "0x2", "0x0", 1)} {
		if neighbour(bad, addr) != "" {
			t.Fatal("ambiguous neighbour")
		}
	}
	base := Trial{scope: "192.168.9.0/24", profiles: true}
	if _, err := base.ForTUN(); err == nil {
		t.Fatal("bridge tun")
	}
	one, e := base.ForClient(addr)
	if e != nil {
		t.Fatal(e)
	}
	one.tunMAC = mac
	if !one.validTUNScope() {
		t.Fatal("single client")
	}
	if _, err := one.ForClient(addr.Next()); err == nil {
		t.Fatal("retargeted")
	}
	if _, err := one.Forward(context.Background()); err == nil {
		t.Fatal("persistent tun")
	}
	ops := one.plan()
	for _, s := range ops {
		for _, cmd := range []string{s.add, s.undo} {
			if strings.Contains(cmd, "TPROXY") || strings.Contains(cmd, base.scope) || strings.Contains(cmd, "table main") {
				t.Fatal(cmd)
			}
			if strings.Contains(cmd, "PREROUTING") && (!strings.Contains(cmd, mac) || !strings.Contains(cmd, addr.String()+"/32") || !strings.Contains(cmd, gate)) {
				t.Fatal(cmd)
			}
			if strings.Contains(cmd, "FORWARD") || strings.Contains(cmd, "POSTROUTING") {
				if !strings.Contains(cmd, addr.String()+"/32") || !strings.Contains(cmd, "b2pktun0") || !strings.Contains(cmd, gate) || !strings.Contains(cmd, lease) {
					t.Fatal(cmd)
				}
			}
			if strings.Contains(cmd, "-j MARK") && !strings.Contains(cmd, lease) {
				t.Fatal(cmd)
			}
			if strings.Contains(cmd, "ip -4 rule ") && !strings.Contains(cmd, "from "+addr.String()+"/32 iif br0 fwmark "+mark) {
				t.Fatal(cmd)
			}
		}
	}
	if !strings.Contains(ops[len(ops)-1].add, "PREROUTING") {
		t.Fatal("entry not last")
	}
	for fail := range len(ops) + 1 {
		var log, want []string
		one.run = func(cmd string) (string, error) {
			if strings.Contains(cmd, " show") || strings.Contains(cmd, " -S") || strings.Contains(cmd, " list") {
				return "", nil
			}
			if fail < len(ops) && cmd == ops[fail].add {
				return "", ErrConflict
			}
			log = append(log, cmd)
			return "", nil
		}
		entered := false
		e := one.apply(context.Background(), false, func() error { entered = true; return ErrCheck })
		for i := range fail {
			want = append(want, ops[i].add)
		}
		for i := fail - 1; i >= 0; i-- {
			want = append(want, ops[i].undo)
		}
		if e == nil || entered != (fail == len(ops)) || !slices.Equal(log, want) {
			t.Fatal(fail, e, log)
		}
	}
	one.client = netip.Addr{}
	if one.validTUNScope() {
		t.Fatal("lost address")
	}
}

func TestTUNNoReturn(t *testing.T) {
	var s tunTraffic
	if !s.observe(0, 0) || !s.observe(1, 0) || !s.observe(1, 1) || !s.observe(5, 1) || s.observe(9, 1) {
		t.Fatal("silent tunnel")
	}
}

func TestHookVerificationRetriesReadOnly(t *testing.T) {
	for _, transient := range []bool{false, true} {
		reads := 0
		tr := Trial{scope: "192.168.9.0/24", policy: &networkPolicy{mode: "tun", scope: "home"}}
		tr.run = func(cmd string) (string, error) {
			if !strings.Contains(cmd, " -C ") {
				t.Fatal("mutation", cmd)
			}
			if strings.Contains(cmd, " -C FORWARD ") {
				reads++
				if reads == 1 || !transient {
					return "", ErrConflict
				}
			}
			return "", nil
		}
		if err := tr.verifyHooks(); (err == nil) != transient || !transient && err != errFilter || reads < 2 {
			t.Fatal("unexpected retry", transient, reads)
		}
	}
}

func TestTUNMissingCounters(t *testing.T) {
	reads := 0
	tr := Trial{tunMAC: "02:00:00:00:00:21", run: func(cmd string) (string, error) {
		reads++
		return "1 5 MARK tcp", nil // UDP rule disappeared
	}}
	if err := tr.healthyTUN(&tunTraffic{}); err != errCounters || reads != 1 {
		t.Fatal("missing rule", err, reads)
	}
}

func TestFirewallTransientReadIsRetried(t *testing.T) {
	n := 0
	tr := &Trial{scope: "192.168.9.0/24", policy: &networkPolicy{mode: "tun", scope: "home"}}
	tr.run = func(cmd string) (string, error) {
		if strings.Contains(cmd, " -C ") {
			return "", nil
		}
		if cmd != "iptables -t mangle -nvx -L B2PK_TRIAL" {
			t.Fatal("unexpected write", cmd)
		}
		n++
		if n == 1 {
			return "", ErrConflict
		}
		return "1 5 MARK tcp\n1 5 MARK udp", nil
	}
	f := Forward{t: tr, until: time.Now().Add(LeaseTime)}
	until := f.until
	if err := f.CheckFirewall(); err != nil || n != 2 || f.until != until {
		t.Fatal(err, n)
	}
}

func TestFirewallEventReadsOnly(t *testing.T) {
	for _, ok := range []bool{false, true} {
		read := 0
		tr := &Trial{scope: "192.168.9.0/24", policy: &networkPolicy{mode: "tun", scope: "home"}}
		tr.run = func(cmd string) (string, error) {
			read++
			if strings.Contains(cmd, " -C ") {
				return "", nil
			}
			if cmd != "iptables -t mangle -nvx -L B2PK_TRIAL" {
				t.Fatal("unexpected write", cmd)
			}
			if ok {
				return "1 5 MARK tcp\n1 5 MARK udp", nil
			}
			return "", ErrConflict
		}
		f := Forward{t: tr}
		if f.CheckFirewall() != ErrExpired || read != 0 {
			t.Fatal("expired gate checked")
		}
		f.until = time.Now().Add(LeaseTime)
		until := f.until
		if err := f.CheckFirewall(); (err == nil) != ok || until != f.until || read == 0 {
			t.Fatal(err)
		}
	}
}

func TestHookFailureLocation(t *testing.T) {
	for pattern, want := range map[string]error{" -C PREROUTING ": errIngress, " -C POSTROUTING ": errNAT, " -C FORWARD ": errFilter, "ip -4 route get ": errWGPath} {
		tr := Trial{scope: "192.168.9.0/24", policy: &networkPolicy{mode: "tun", scope: "home"}, sharing: true}
		tr.run = func(cmd string) (string, error) {
			if !strings.Contains(cmd, " -C ") && !strings.HasPrefix(cmd, "ip -4 route get ") {
				t.Fatal("mutation", cmd)
			}
			if strings.Contains(cmd, pattern) {
				return "", ErrConflict
			}
			return "", nil
		}
		if got := tr.checkHooks(); got != want {
			t.Fatal(pattern, got)
		}
	}
}
