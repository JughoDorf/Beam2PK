package keenetic

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Saved forms from Entware, with a synthetic LAN. Neither the output
// serializer nor the repair plan is used to produce these fixtures.
func repairFixture(t *testing.T, wg bool, deleted int) (*Trial, *[]string) {
	t.Helper()
	const home = "192.168.9.0/24"
	tr := &Trial{profiles: true, scope: home, policy: &networkPolicy{mode: "tun", scope: "home", sample: netip.MustParseAddr("192.168.9.2")}, sharing: wg}
	tr.overlay = []string{"-i br0 -p udp -m udp --sport 41641 -j RETURN"}
	const gated = " -m mark --mark 0x4250 -m set --match-set b2pk_trial_gate src -m set --match-set b2pk_trial_live src -j ACCEPT"
	rules := []string{
		"-A FORWARD -s " + home + " -i br0 -o b2pktun0" + gated,
		"-A FORWARD -d " + home + " -i b2pktun0 -o br0 -m conntrack --ctstate RELATED,ESTABLISHED -m set --match-set b2pk_trial_gate dst -m set --match-set b2pk_trial_live dst -j ACCEPT",
		"-A POSTROUTING -s " + home + " -o b2pktun0" + gated,
	}
	mangle := "-N B2PK_TRIAL\n-A PREROUTING -s " + home + " -i br0 -m set --match-set b2pk_trial_gate src -j B2PK_TRIAL"
	if wg {
		rules = append(rules, "-A FORWARD -s "+shareCIDR+" -i b2wg0 -o b2pktun0"+gated, "-A POSTROUTING -s "+shareCIDR+" -o b2pktun0"+gated)
		mangle += "\n-A PREROUTING -s " + shareCIDR + " -i b2wg0 -m set --match-set b2pk_trial_gate src -j B2PK_TRIAL"
	}
	mangle += "\n-A B2PK_TRIAL -m addrtype --dst-type LOCAL -j RETURN"
	for _, network := range bypassDestinations {
		mangle += "\n-A B2PK_TRIAL -d " + network + " -j RETURN"
	}
	mangle += "\n-A B2PK_TRIAL " + tr.overlay[0]
	for _, proto := range []string{"tcp", "udp"} {
		mangle += "\n-A B2PK_TRIAL -p " + proto + " -m set --match-set b2pk_trial_live src -j MARK --set-xmark 0x4250/0xffffffff"
	}
	var writes []string
	var outputs []stage
	for _, op := range tr.plan() {
		if strings.Contains(op.undo, " -D FORWARD ") || strings.Contains(op.undo, " -D POSTROUTING ") {
			outputs = append(outputs, op)
		}
	}
	if len(outputs) != len(rules) {
		t.Fatal("plan mismatch")
	}
	tr.run = func(cmd string) (string, error) {
		switch {
		case cmd == "iptables -t mangle -S":
			return mangle, nil
		case cmd == "iptables -t mangle -nvx -L B2PK_TRIAL":
			return "0 0 RETURN udp -- br0\n2 5 MARK tcp\n3 5 MARK udp", nil
		case strings.HasPrefix(cmd, "ip -4 route get "):
			return "192.0.2.8 dev b2pktun0 table 218", nil
		case strings.HasPrefix(cmd, "ipset save "):
			name := strings.TrimPrefix(cmd, "ipset save ")
			out := "create " + name + gateSpec + "\nadd " + name + " " + home + " timeout 19"
			if wg {
				out += "\nadd " + name + " " + sharePeer + " timeout 19"
			}
			return out, nil
		case cmd == "iptables -t filter -S FORWARD" || cmd == "iptables -t nat -S POSTROUTING":
			base := strings.Fields(cmd)[4]
			out := "-P " + base + " DROP\n-A " + base + " -j FOREIGN"
			for i, r := range rules {
				if deleted&(1<<i) == 0 && strings.HasPrefix(r, "-A "+base+" ") {
					out += "\n" + r
				}
			}
			return out, nil
		case strings.HasPrefix(cmd, "iptables -t mangle -C PREROUTING "):
			return "", nil
		}
		for i, op := range outputs {
			switch cmd {
			case strings.Replace(op.undo, " -D ", " -C ", 1):
				if deleted&(1<<i) != 0 {
					return "", ErrConflict
				}
				return "", nil
			case op.add:
				if deleted&(1<<i) == 0 || !strings.Contains(cmd, "--match-set "+gate+" ") || !strings.Contains(cmd, "--match-set "+lease+" ") {
					t.Fatalf("invalid write %q", cmd)
				}
				writes = append(writes, cmd)
				deleted &^= 1 << i
				return "", nil
			}
		}
		t.Fatalf("forbidden command %q", cmd)
		return "", ErrConflict
	}
	return tr, &writes
}

func TestUnallocatedTable(t *testing.T) {
	const read = "ip -4 route show table " + table
	const diag = "Error: ipv4: FIB table does not exist.\nDump terminated\n"
	if !unallocatedTable(read, 2, 0, diag) ||
		unallocatedTable(read, 2, 1, diag) || unallocatedTable(read, 1, 0, diag) ||
		unallocatedTable(read, 2, 0, diag+"another error") || unallocatedTable(read, 2, 0, "Permission denied") ||
		unallocatedTable(read+"0", 2, 0, diag) || unallocatedTable("ip -4 route get 192.0.2.1", 2, 0, diag) {
		t.Fatal("only a missing, unused reserved table is empty")
	}
}

func TestGateHeaderFormats(t *testing.T) {
	for _, name := range []string{gate, lease} {
		head := "create " + name + gateSpec
		const extra = " bucketsize 12 initval 0x"
		for _, suffix := range []string{"", extra + "9bfb7d81", extra + "0", extra + "00abcdef"} {
			if !gateHeader(head+suffix, name) {
				t.Fatal(suffix)
			}
		}
		for _, bad := range []string{head + extra, head + extra + "ff counters", head + extra + "123456789",
			head + extra + "abcdefgg", head + extra + "1\nadd " + name, head + " bucketsize 8 initval 0xff",
			head + " timeout 1", head + "\nadd " + name, strings.Replace(head, "35", "36", 1)} {
			if gateHeader(bad, name) {
				t.Fatal(bad)
			}
		}
	}
	if gateHeader("create foreign"+gateSpec, "foreign") {
		t.Fatal("foreign set")
	}
}

func TestRepairEverySubset(t *testing.T) {
	for _, wg := range []bool{false, true} {
		n := 8
		if wg {
			n = 32
		}
		for mask := 0; mask < n; mask++ {
			t.Run(fmt.Sprintf("wg-%v-%d", wg, mask), func(t *testing.T) {
				tr, writes := repairFixture(t, wg, mask)
				constChecks := func() bool { return true }
				_, err := tr.repairOutputs(true, constChecks)
				if (err == nil) != (mask == 0) || len(*writes) != 0 {
					t.Fatal("check mode", err, *writes)
				}
				added, err := tr.repairOutputs(false, constChecks)
				if err != nil || added != len(*writes) {
					t.Fatal(added, err, *writes)
				}
				if n, e := tr.repairOutputs(false, constChecks); e != nil || n != 0 || added != len(*writes) {
					t.Fatal("duplicate", n, e)
				}
			})
		}
	}
}

func TestRepairRejectsUnsafeState(t *testing.T) {
	for _, tc := range []struct{ name, cmd, from, to string }{
		{"lease", "ipset save " + lease, "timeout 19", "timeout 5"},
		{"gate", "ipset save " + gate, "timeout 19", "timeout 0"},
		{"empty", "ipset save " + gate, "add ", "other "},
		{"wrong scope", "ipset save " + gate, "/24", "/23"},
		{"wg missing", "ipset save " + lease, sharePeer, "10.0.0.8"},
		{"overlay", "iptables -t mangle -S", "41641", "41642"},
		{"ingress", "iptables -t mangle -S", "-i br0", "-i br1"},
		{"mark", "iptables -t mangle -S", "0x4250", "0x4260"},
		{"foreign", "iptables -t filter -S FORWARD", "FOREIGN", "b2pktun0"},
		{"duplicate", "iptables -t nat -S POSTROUTING", "FOREIGN", "FOREIGN\n-A POSTROUTING -s 192.168.9.0/24 -o b2pktun0 -m mark --mark 0x4250 -m set --match-set b2pk_trial_gate src -m set --match-set b2pk_trial_live src -j ACCEPT"},
		{"route", "ip -4 route get", "dev b2pktun0", "dev ppp0"},
		{"read failure", "iptables -t nat -S POSTROUTING", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, writes := repairFixture(t, true, 3)
			orig := tr.run
			tr.run = func(cmd string) (string, error) {
				out, e := orig(cmd)
				if cmd == tc.cmd || tc.cmd == "ip -4 route get" && strings.HasPrefix(cmd, tc.cmd) {
					if tc.from == "" {
						return "", ErrConflict
					}
					out = strings.ReplaceAll(out, tc.from, tc.to)
				}
				return out, e
			}
			if _, err := tr.repairOutputs(false, func() bool { return true }); err == nil || len(*writes) != 0 {
				t.Fatal(err, *writes)
			}
		})
	}
}

func TestRepairSessionAndExpiry(t *testing.T) {
	tr, writes := repairFixture(t, true, 31)
	checks := 0
	if _, e := tr.repairOutputs(false, func() bool { checks++; return checks == 1 }); e == nil || len(*writes) != 0 {
		t.Fatal(e, *writes)
	}
	f := &Forward{t: tr, until: time.Now().Add(LeaseTime)}
	expires := f.until
	if f.RepairFirewall(errIngress) || f.RepairFirewall(errCounters) || f.RepairFirewall(errWGPath) || !expires.Equal(f.until) {
		t.Fatal("non-repairable cause")
	}
	f.closed = true
	if f.RepairFirewall(errNAT) {
		t.Fatal("closed")
	}
	tr.policy.scope = "selected"
	tr.policy.sources = []string{"02:00:00:00:00:01"}
	if _, e := tr.repairOutputs(false, func() bool { return true }); e == nil || len(*writes) != 0 {
		t.Fatal("widened scope")
	}
}

func TestRepairInterruptedBetweenWrites(t *testing.T) {
	for _, mode := range []string{"expiry", "write error", "second reset", "route change"} {
		t.Run(mode, func(t *testing.T) {
			tr, writes := repairFixture(t, true, 31)
			orig := tr.run
			tr.run = func(cmd string) (string, error) {
				if len(*writes) == 1 {
					if mode == "expiry" && cmd == "ipset save "+gate {
						return "create " + gate + gateSpec, nil
					}
					if mode == "write error" && strings.HasPrefix(cmd, "iptables -t filter -A ") {
						return "", ErrConflict
					}
				}
				if len(*writes) == 5 {
					if mode == "second reset" && cmd == "iptables -t nat -S POSTROUTING" {
						return "-P POSTROUTING ACCEPT", nil
					}
					if mode == "route change" && strings.Contains(cmd, " iif "+shareDev+" mark ") {
						return "192.0.2.8 dev ppp0", nil
					}
				}
				return orig(cmd)
			}
			n, err := tr.repairOutputs(false, func() bool { return true })
			if err == nil || n != len(*writes) || (mode == "expiry" || mode == "write error") && n != 1 {
				t.Fatal(n, err, *writes)
			}
			// A later event sees whatever survived and must not add duplicates.
			tr.run = orig
			if _, e := tr.repairOutputs(false, func() bool { return true }); e != nil || len(*writes) != 5 {
				t.Fatal(e, *writes)
			}
		})
	}
}

func TestReloadRechecksOutputSnapshots(t *testing.T) {
	const filter = "iptables -t filter -S FORWARD"
	const nat = "iptables -t nat -S POSTROUTING"
	for _, tc := range []struct {
		name        string
		first       string
		secondFails bool
	}{
		{"filter unavailable", filter, false},
		{"nat unavailable after stale filter snapshot", nat, false},
		{"different table unavailable on retry", nat, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Only the LAN NAT rule is actually missing. The first snapshot
			// may also show an empty FORWARD while NDM is populating it.
			tr, writes := repairFixture(t, true, 4)
			f := &Forward{t: tr, until: time.Now().Add(LeaseTime)}
			until := f.until
			run := tr.run
			passes := 0
			tr.run = func(cmd string) (string, error) {
				if cmd == filter {
					passes++
				}
				if passes == 1 && cmd == tc.first || passes == 2 && tc.secondFails && cmd == filter {
					return "-P FORWARD DROP", ErrConflict
				}
				if passes == 1 && cmd == filter {
					return "-P FORWARD DROP", nil
				}
				if len(*writes) == 0 && strings.Contains(cmd, " -C FORWARD ") {
					t.Fatal("attempt to use an incomplete plan")
				}
				return run(cmd)
			}
			added, ok := f.repairReload(t.Context(), false, func() bool { return true })
			if added != len(*writes) || f.until != until || ok == tc.secondFails {
				t.Fatal("unexpected repair result or extended deadline", ok, f.until)
			}
			if tc.secondFails {
				if passes != 2 || len(*writes) != 0 {
					t.Fatal("more than one retry or partial plan applied", passes, *writes)
				}
				return
			}
			// The third read verifies the single successful write.
			if passes != 3 || len(*writes) != 1 || !strings.Contains((*writes)[0], " -I POSTROUTING ") {
				t.Fatal("unexpected plan", passes, *writes)
			}
		})
	}
}

func TestReloadReadBoundaries(t *testing.T) {
	for _, scenario := range []string{"cancelled", "lost ownership", "short lease", "malformed", "foreign", "failed write", "lost acknowledgement", "after write"} {
		t.Run(scenario, func(t *testing.T) {
			tr, writes := repairFixture(t, true, 1)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			until := time.Now().Add(LeaseTime)
			if scenario == "short lease" {
				until = time.Now().Add(6500 * time.Millisecond)
			}
			f := &Forward{t: tr, until: until}
			owned := true
			reads, attempts := 0, 0
			run := tr.run
			tr.run = func(cmd string) (string, error) {
				if cmd == "iptables -t filter -S FORWARD" {
					reads++
					switch scenario {
					case "cancelled":
						cancel()
						return "", ErrConflict
					case "lost ownership":
						owned = false
						return "", ErrConflict
					case "short lease":
						return "", ErrConflict
					case "malformed":
						return "-P INPUT ACCEPT", nil
					case "foreign":
						return "-P FORWARD DROP\n-A FORWARD -i b2pktun0 -j ACCEPT", nil
					case "after write":
						if attempts != 0 {
							return "", ErrConflict
						}
					}
				}
				if strings.HasPrefix(cmd, "iptables -t filter -A ") {
					attempts++
					switch scenario {
					case "failed write":
						return "", errReloadRead
					case "lost acknowledgement":
						_, _ = run(cmd)
						return "", errReloadRead
					}
				}
				return run(cmd)
			}
			if _, ok := f.repairReload(ctx, false, func() bool { return owned }); ok || f.until != until {
				t.Fatal("reported success or changed deadline")
			}
			wantReads, wantAttempts, wantWrites := 1, 0, 0
			switch scenario {
			case "failed write":
				wantAttempts = 1
			case "lost acknowledgement":
				wantAttempts, wantWrites = 1, 1
			case "after write":
				wantReads, wantAttempts, wantWrites = 2, 1, 1
			}
			if reads != wantReads || attempts != wantAttempts || len(*writes) != wantWrites {
				t.Fatal("unexpected retry", reads, attempts, *writes)
			}
			if wantWrites != 0 {
				// A subsequent independent event must see the actual
				// kernel state without replaying the previous command.
				tr.run = run
				if n, ok := f.repairReload(ctx, false, func() bool { return owned }); !ok || n != 0 || len(*writes) != 1 {
					t.Fatal("replayed a previous write", *writes)
				}
			}
		})
	}
}
