package keenetic

import (
	"os"
	"strings"

	"beam2pk/internal/probe"
)

// Only the global policy can decide the outbound before domain matching.
// Otherwise the engine rejects UDP/443 at the VPN rule, leaving local and
// direct services alone. No module loading or persistent WAN rule.
func (t *Trial) WithQUICReject() *Trial {
	if !t.validNetwork() {
		return t
	}
	targets, err := os.ReadFile("/proc/net/ip_tables_targets")
	if err != nil || !strings.Contains("\n"+string(targets)+"\n", "\nREJECT\n") {
		return t
	}
	one := *t
	one.rejectQUIC = true
	return &one
}

// TODO(verify-on-router): check both iptables listings on Entware. This is
// the last rule in our private chain. Falling off its end already returns
// to the caller. Counting this subset AFTER MARK preserves the mark and
// the path to FORWARD/REJECT, without reading the whole filter table.
const quicTail = "-i br0 -p udp -m udp --dport 443 -m mark --mark " + mark + " -j RETURN"

func quicCounterLine(line string) bool {
	// Numeric -nvx listing. A different port, address, interface, mark
	// or additional condition cannot justify ignoring stalled packets.
	expected := [...]string{"RETURN", "udp", "--", "br0", "*", "0.0.0.0/0", "0.0.0.0/0", "udp", "dpt:443", "mark", "match", mark}
	i := -2 // packet and byte counts
	for field := range strings.FieldsSeq(line) {
		if i >= len(expected) || i >= 0 && !strings.EqualFold(field, expected[i]) {
			return false
		}
		i++
	}
	return i == len(expected)
}

// TODO(verify-on-router): validate both marked paths and ICMP on clients.
// On a missed hook the engine still enforces the same scoped decision.
// Both leases, original ingress, VPN mark and protocol are mandatory.
func (t *Trial) planQUIC(add func(string, string)) {
	base := "INPUT"
	out := ""
	if t.isTUN() {
		base = "FORWARD"
		out = " -o " + probe.TUNName
	}
	args := " -s " + t.source() + " -i br0" + out + " -p udp -m udp --dport 443 -m mark --mark " + mark +
		" -m set --match-set " + gate + " src -m set --match-set " + lease + " src -j REJECT --reject-with icmp-port-unreachable"
	add("iptables -t filter -I "+base+" 1"+args, "iptables -t filter -D "+base+args)
}
