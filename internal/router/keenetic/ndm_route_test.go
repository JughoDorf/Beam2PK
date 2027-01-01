package keenetic

import (
	"fmt"
	"math/bits"
	"strings"
	"testing"
)

// No kernel operations. Expose an independent snapshot of the Hopper
// command output, including separate selectors for the optional WG ingress.
func hopperTables(t *testing.T, wg bool, missing int, outputs int) (*Trial, *[]string) {
	t.Helper()
	tr, _ := repairFixture(t, wg, outputs)
	old := tr.run
	var writes []string
	tr.run = func(cmd string) (string, error) {
		switch cmd {
		case "ip -4 route show table 218":
			if missing&1 != 0 {
				return "", nil
			}
			return "default dev b2pktun0 scope link", nil
		case "ip -4 rule show":
			out := "0: from all lookup local\n"
			if missing&2 == 0 {
				out += "218: from 192.168.9.0/24 fwmark 0x4250 iif br0 lookup 218\n"
			}
			if wg && missing&4 == 0 {
				out += "218: from 10.214.84.2 fwmark 0x4250 iif b2wg0 lookup 218\n"
			}
			return out + "32766: from all lookup main", nil
		case "iptables -t mangle -S":
			body, err := old(cmd)
			return "-P PREROUTING ACCEPT\n" + body, err
		}
		if strings.HasPrefix(cmd, "ip -4 route get ") && missing != 0 {
			return "192.0.2.8 dev ppp0", nil
		}
		if strings.HasPrefix(cmd, "ip -4 route add ") || strings.HasPrefix(cmd, "ip -4 rule add ") {
			flag := 0
			switch cmd {
			case "ip -4 route add default dev b2pktun0 table 218":
				flag = 1
			case "ip -4 rule add pref 218 from 192.168.9.0/24 iif br0 fwmark 0x4250 table 218":
				flag = 2
			case "ip -4 rule add pref 218 from 10.214.84.2/32 iif b2wg0 fwmark 0x4250 table 218":
				if wg {
					flag = 4
				}
			}
			if flag&missing == 0 {
				t.Fatalf("foreign or duplicate write %q", cmd)
			}
			missing &^= flag
			writes = append(writes, cmd)
			return "", nil
		}
		if strings.Contains(cmd, " -I ") || strings.Contains(cmd, " -A ") || strings.Contains(cmd, " -D ") {
			t.Fatalf("changed firewall %s", cmd)
		}
		return old(cmd)
	}
	return tr, &writes
}

func TestHopperTUNRoute(t *testing.T) {
	safe := func() bool { return true }
	for _, wg := range []bool{false, true} {
		for missing := 0; missing < 8; missing++ {
			if !wg && missing >= 4 {
				break
			}
			t.Run(fmt.Sprintf("wg-%v-missing-%d", wg, missing), func(t *testing.T) {
				tr, writes := hopperTables(t, wg, missing, 0)
				n, why := tr.reconcileTUN(safe, true)
				if why != "" || n != bits.OnesCount(uint(missing)) || n != len(*writes) {
					t.Fatal(n, why, *writes)
				}
				if again, why := tr.reconcileTUN(safe, true); again != 0 || why != "" || n != len(*writes) {
					t.Fatal("duplicate", again, why)
				}
			})
		}
	}
}

func TestHopperIntactGateReads(t *testing.T) {
	tr, writes := hopperTables(t, true, 0, 0)
	run := tr.run
	reads := map[string]int{}
	tr.run = func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "ipset save ") {
			reads[cmd]++
		}
		return run(cmd)
	}
	n, why := tr.reconcileTUN(func() bool { return true }, false)
	if n != 0 || why != "" || len(*writes) != 0 || len(reads) != 2 ||
		reads["ipset save "+gate] != 1 || reads["ipset save "+lease] != 1 {
		t.Fatal(n, why, reads, *writes)
	}
}

func TestHopperRouteRefusals(t *testing.T) {
	for _, scenario := range []string{"owner", "output", "foreign", "duplicate", "truncated", "denied", "short", "scope", "wrong-path", "address-change", "peer"} {
		t.Run(scenario, func(t *testing.T) {
			deleted := 0
			if scenario == "output" {
				deleted = 1
			}
			tr, writes := hopperTables(t, true, 1, deleted)
			run := tr.run
			owner := true
			tr.run = func(cmd string) (string, error) {
				res, err := run(cmd)
				switch {
				case scenario == "owner" && cmd == "ipset save "+gate:
					owner = false
				case scenario == "foreign" && cmd == "ip -4 route show table 218":
					return "default dev ppp0", nil
				case scenario == "duplicate" && cmd == "ip -4 rule show":
					return res + "\n218: from all lookup 218", nil
				case scenario == "truncated" && cmd == "ip -4 rule show":
					return "invalid", nil
				case scenario == "denied" && cmd == "ip -4 rule show":
					return res, ErrConflict
				case scenario == "short" && cmd == "ipset save "+lease:
					return strings.ReplaceAll(res, "timeout 19", "timeout 2"), nil
				case scenario == "scope" && cmd == "iptables -t mangle -S":
					return strings.ReplaceAll(res, "-i br0", "-i br1"), nil
				case scenario == "address-change" && cmd == "ip -4 rule show":
					return strings.ReplaceAll(res, "192.168.9.0/24", "192.168.9.0/23"), nil
				case scenario == "peer" && cmd == "ipset save "+gate:
					return strings.ReplaceAll(res, sharePeer, "10.214.84.3"), nil
				case scenario == "wrong-path" && strings.HasPrefix(cmd, "ip -4 route get "):
					return "192.0.2.8 dev ppp0", nil
				}
				return res, err
			}
			n, why := tr.reconcileTUN(func() bool { return owner }, true)
			if why == "" {
				t.Fatal("unverified route accepted")
			}
			if scenario == "wrong-path" {
				if why != "lookup" || n != 1 {
					t.Fatal(n, why)
				}
			} else if n != 0 || len(*writes) != 0 {
				t.Fatal("unexpected write", n, why, *writes)
			}
		})
	}
	for _, err := range []error{nil, ErrConflict, ErrLeaseWrite, ErrCheck, ErrGateMismatch, ErrExpired, errReset, errFilter, errCounters} {
		if TUNLookupFailed(err) {
			t.Fatal("unsafe retry", err)
		}
	}
}
