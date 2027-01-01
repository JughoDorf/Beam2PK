package keenetic

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Output order and set metadata from the KN-3811 after a partial stop.
const savedIngress = "-A PREROUTING -s 10.214.84.2/32 -i b2wg0 -m set --match-set b2pk_trial_gate src -j B2PK_TRIAL"

func TestDetachedTUNFragments(t *testing.T) {
	const listing = "iptables -t mangle -S"
	const dst = "B2PK_TRIAL -d 10.0.0.0/8 -j RETURN"
	const udp = "B2PK_TRIAL -p udp -m set --match-set b2pk_trial_live src -j MARK "
	const markRule = udp + "--set-mark 0x4250"
	const saved = "-N B2PK_TRIAL\n-A " + dst + "\n-A " + udp + "--set-xmark 0x4250/0xffffffff"
	const del = "iptables -t mangle -D "
	for _, scenario := range []string{"recover", "quic", "other-port", "ingress", "foreign", "duplicate", "changed", "active", "extra reference", "missing rule", "conflict"} {
		t.Run(scenario, func(t *testing.T) {
			state := residualState()
			state["ipset list -n"] = lease
			state["ipset list "+lease] = "References: 1"
			state[listing], state[listing+" "+chain] = saved, saved
			state["iptables -t mangle -C "+dst] = ""
			state["iptables -t mangle -C "+markRule] = ""
			switch scenario {
			case "quic", "other-port":
				tail := quicTail
				if scenario == "other-port" {
					tail = strings.Replace(tail, "443", "444", 1)
				}
				extra := "\n-A " + chain + " " + tail
				state[listing] += extra
				state[listing+" "+chain] += extra
				state["iptables -t mangle -C "+chain+" "+tail] = ""
			case "ingress":
				state["ipset list -n"] += "\n" + gate
				state[listing] += "\n" + savedIngress
			case "foreign", "duplicate":
				extra := "\n-A " + dst
				if scenario == "foreign" {
					extra = "\n-A B2PK_TRIAL -j DROP"
				}
				state[listing] += extra
				state[listing+" "+chain] += extra
			case "active":
				state["ipset save "+lease] += "\nadd " + lease + " 192.168.9.0/24 timeout 1"
			case "extra reference":
				state["ipset list "+lease] = "References: 2"
			case "conflict":
				state["ip -4 rule show"] += "\n218: from all lookup 218"
			}
			var removed []string
			reads := 0
			tr := Trial{scope: "192.168.9.0/24", sharing: true}
			tr.run = func(cmd string) (string, error) {
				if scenario == "missing rule" && cmd == "iptables -t mangle -C "+markRule {
					return "", ErrConflict
				}
				if cmd == listing+" "+chain {
					reads++
					if scenario == "changed" && reads == 2 {
						return saved + "\n-A B2PK_TRIAL -j DROP", nil
					}
				}
				if out, ok := state[cmd]; ok {
					return out, nil
				}
				removed = append(removed, cmd)
				switch cmd {
				case del + markRule:
					state["ipset list "+lease] = "References: 0"
				case "iptables -t mangle -X " + chain:
					state[listing] = ""
				case "ipset destroy " + lease:
					state["ipset list -n"] = ""
				}
				return "", nil
			}
			if tr.conflicts() == nil || len(removed) != 0 {
				t.Fatal("read-only check")
			}
			err := tr.checkRules(true)
			if scenario == "recover" || scenario == "quic" {
				want := []string{del + dst, del + markRule, "iptables -t mangle -X " + chain, "ipset destroy " + lease}
				if scenario == "quic" {
					want = append([]string{del + chain + " " + quicTail}, want...)
				}
				if err != nil || tr.conflicts() != nil || !slices.Equal(removed, want) {
					t.Fatal(err, removed)
				}
			} else if !errors.Is(err, ErrConflict) || len(removed) != 0 {
				t.Fatal(err, removed)
			}
		})
	}
}

func residualState() map[string]string {
	return map[string]string{
		"iptables -t mangle -S":                     "-P PREROUTING ACCEPT\n-N B2PK_TRIAL\n" + savedIngress,
		"iptables -t mangle -S " + chain:            "-N B2PK_TRIAL",
		"iptables -t filter -S FORWARD":             "-A FORWARD -i b2wg0 -o ppp0 -j ACCEPT",
		"iptables -t nat -S POSTROUTING":            "-A POSTROUTING -o ppp0 -j MASQUERADE",
		"ipset list -n":                             "other\n" + gate + "\n" + lease,
		"ipset list " + gate:                        "Name: b2pk_trial_gate\nReferences: 1\nMembers:",
		"ipset list " + lease:                       "Name: b2pk_trial_live\nReferences: 0\nMembers:",
		"ipset save " + gate:                        "create b2pk_trial_gate hash:net family inet hashsize 64 maxelem 4 timeout 35",
		"ipset save " + lease:                       "create b2pk_trial_live hash:net family inet hashsize 64 maxelem 4 timeout 35",
		"ip -4 rule show":                           "0: from all lookup local",
		"ip -4 route show table 218":                "",
		"iptables -t mangle -C PREROUTING" + wgJump: "",
	}
}

func TestRecoverEmptyAfterStop(t *testing.T) {
	const jump = "iptables -t mangle -D PREROUTING" + wgJump
	want := []string{jump, "iptables -t mangle -X " + chain, "ipset destroy " + lease, "ipset destroy " + gate}
	for _, interrupt := range []int{-1, 0, 1, 2, 3} {
		state := residualState()
		var removed []string
		tr := Trial{scope: "192.168.9.0/24", sharing: true}
		tr.run = func(cmd string) (string, error) {
			if v, ok := state[cmd]; ok {
				return v, nil
			}
			if interrupt >= 0 && len(removed) == interrupt {
				return "", errors.New("busy")
			}
			switch cmd {
			case jump:
				state["iptables -t mangle -S"] = "-N " + chain
				state["ipset list "+gate] = "References: 0"
			case "iptables -t mangle -X " + chain:
				state["iptables -t mangle -S"] = ""
			case "ipset destroy " + lease:
				state["ipset list -n"] = "other\n" + gate
			case "ipset destroy " + gate:
				state["ipset list -n"] = "other"
			default:
				t.Fatal("unexpected mutation", cmd)
			}
			removed = append(removed, cmd)
			return "", nil
		}
		if tr.conflicts() == nil || len(removed) != 0 {
			t.Fatal("read-only check modified rules")
		}
		if err := tr.Dry(context.Background()); err == nil || len(removed) > 0 {
			t.Fatal("dry check modified existing objects")
		}
		if interrupt >= 0 {
			if e := tr.checkRules(true); !errors.Is(e, ErrConflict) || len(removed) != interrupt {
				t.Fatal("unsafe after interruption", e, removed)
			}
			interrupt = -1
		}
		if e := tr.checkRules(true); e != nil || tr.checkRules(true) != nil || !slices.Equal(removed, want) {
			t.Fatal("recovery/idempotence", e, removed)
		}
	}
}

func TestRecoverEmptyBridge(t *testing.T) {
	const src = "192.168.9.0/24"
	const bridge = "-A PREROUTING -s " + src + " -i br0 -m set --match-set b2pk_trial_gate src -j B2PK_TRIAL"
	const jump = " PREROUTING -i br0 -s " + src + " -m set --match-set b2pk_trial_gate src -j B2PK_TRIAL"
	for _, sharing := range []bool{false, true} {
		tr := Trial{scope: src, sharing: sharing}
		state := residualState()
		listing := "-N " + chain + "\n" + bridge
		want := []string{}
		if sharing {
			listing += "\n" + savedIngress
			state["ipset list "+gate] = "References: 2"
			want = append(want, "iptables -t mangle -D PREROUTING"+wgJump)
		}
		state["iptables -t mangle -S"] = listing
		state["iptables -t mangle -C"+jump] = ""
		want = append(want, "iptables -t mangle -D"+jump, "iptables -t mangle -X "+chain, "ipset destroy "+lease, "ipset destroy "+gate)
		var removed []string
		tr.run = func(cmd string) (string, error) {
			if v, ok := state[cmd]; ok {
				return v, nil
			}
			removed = append(removed, cmd)
			if cmd == "iptables -t mangle -D"+jump {
				state["ipset list "+gate] = "References: 0"
			}
			return "", nil
		}
		if !tr.removeEmptyRules() || !slices.Equal(removed, want) {
			t.Fatal(removed)
		}
	}
}

func TestRecoveryRefusesUnsafeState(t *testing.T) {
	const listing = "iptables -t mangle -S"
	for _, tc := range []struct{ name, cmd, value string }{
		{"route", "ip -4 route show table 218", "default dev ppp0"},
		{"priority", "ip -4 rule show", "218: from all lookup main"},
		{"mark", listing, "-A FORWARD -j MARK --set-mark 0x4250"},
		{"another source", listing, strings.Replace(savedIngress, "84.2", "84.3", 1)},
		{"duplicate jump", listing, savedIngress},
		{"MAC filter", listing, "-A PREROUTING -s 192.168.9.0/24 -i br0 -m mac --mac-source 02:00:00:00:00:01 -m set --match-set b2pk_trial_gate src -j B2PK_TRIAL"},
		{"bridge", listing, strings.Replace(savedIngress, "b2wg0", "br0", 1)},
		{"chain rule", listing + " " + chain, "-A B2PK_TRIAL -j RETURN"},
		{"active gate", "ipset save " + gate, "add " + gate + " 192.168.9.0/24 timeout 12"},
		{"active lease", "ipset save " + lease, "add " + lease + " 192.168.9.4 timeout 1"},
		{"other config", "ipset save " + lease, "timeout 36"},
		{"extra reference", "ipset list " + gate, "References: 2"},
		{"pending TUN", "iptables -t filter -S FORWARD", "-o b2pktun0"},
		{"pending NAT", "iptables -t nat -S POSTROUTING", "-o b2pktun0"},
		{"other set", "ipset list -n", profileSet},
		{"failed inspection", "ipset list " + gate, ""},
		{"sharing disabled", "", ""},
		{"renewed between reads", "ipset save " + gate, "late"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := residualState()
			reads := 0
			tr := Trial{scope: "192.168.9.0/24", sharing: tc.cmd != ""}
			tr.run = func(cmd string) (string, error) {
				out, ok := state[cmd]
				if !ok {
					t.Fatal("unexpected mutation", cmd)
				}
				if cmd == tc.cmd {
					reads++
					switch tc.value {
					case "":
						return "", errors.New("read error")
					case "late":
						if reads > 1 {
							out += "\nadd " + gate + " 192.168.9.4"
						}
					default:
						out += "\n" + tc.value
					}
				}
				return out, nil
			}
			if e := tr.checkRules(true); !errors.Is(e, ErrConflict) {
				t.Fatal("unsafe state accepted", e)
			}
		})
	}
}

func TestRetryOnlyExactInstalledJump(t *testing.T) {
	const del = "iptables -t mangle -D PREROUTING" + wgJump
	const check = "iptables -t mangle -C PREROUTING" + wgJump
	for _, present := range []bool{false, true} {
		var log []string
		tr := Trial{run: func(cmd string) (string, error) {
			log = append(log, cmd)
			if len(log) == 1 || !present {
				return "", errors.New("busy")
			}
			return "", nil
		}}
		want := []string{del, check}
		if present {
			want = append(want, del)
		}
		if (tr.undo(del) == nil) != present || !slices.Equal(log, want) {
			t.Fatal(log)
		}
	}
}

// Model a firmware reload that leaves the WG jump and both sets in place
// despite successful deletion calls. Only the final inspection can see it.
func TestCloseFindsReloadedWireGuardJump(t *testing.T) {
	state := residualState()
	tr := &Trial{scope: "192.168.9.0/24", profiles: true, sharing: true,
		policy: &networkPolicy{mode: "tun", scope: "home"}}
	ops := tr.plan()
	var want []string
	want = append(want, "ipset flush "+gate, "ipset flush "+lease)
	for i := len(ops) - 1; i >= 0; i-- {
		want = append(want, ops[i].undo)
	}
	var retried []string
	tr.run = func(cmd string) (string, error) {
		if len(want) > 0 {
			if cmd != want[0] {
				t.Fatal(cmd, want[0])
			}
			want = want[1:]
			return "", nil
		}
		if out, found := state[cmd]; found {
			return out, nil
		}
		retried = append(retried, cmd)
		switch cmd {
		case "iptables -t mangle -D PREROUTING" + wgJump:
			state["ipset list "+gate] = "References: 0"
		case "iptables -t mangle -X " + chain:
			state["iptables -t mangle -S"] = ""
		case "ipset destroy " + lease:
			state["ipset list -n"] = gate
		case "ipset destroy " + gate:
			state["ipset list -n"] = "other"
		default:
			t.Fatal("foreign rule", cmd)
		}
		return "", nil
	}
	f := &Forward{t: tr}
	if err := f.Close(); err != nil || len(want) != 0 || len(retried) != 4 {
		t.Fatal(err, want, retried)
	}
}
