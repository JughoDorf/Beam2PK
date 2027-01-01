package keenetic

import (
	"net/netip"
	"strconv"
	"strings"

	"beam2pk/internal/probe"
)

const gateSpec = " hash:net family inet hashsize 64 maxelem 4 timeout 35"

// ipset 7.24 on Linux 6.12 also prints the default bucket size and a
// per-set random uint32 seed. Accept only this exact alternative. An
// extra line (even a single member) must still fail the empty-set check.
func gateHeader(saved, name string) bool {
	if name != gate && name != lease {
		return false
	}
	tail, ok := strings.CutPrefix(saved, "create "+name+gateSpec)
	if !ok || tail == "" {
		return ok
	}
	seed, ok := strings.CutPrefix(tail, " bucketsize 12 initval 0x")
	if !ok || len(seed) == 0 || len(seed) > 8 {
		return false
	}
	_, err := strconv.ParseUint(seed, 16, 32)
	return err == nil
}

type rulesBusy struct{}

func (rulesBusy) Error() string {
	return "Временные правила VPN заняты или их не удалось проверить. Новый перехват не включён."
}
func (rulesBusy) Unwrap() error { return ErrConflict }

var errRulesBusy error = rulesBusy{}

// A partially removed TUN chain must be detached, its lease empty and
// every remaining rule an exact, ordered subset of our own plan.
type emptyRules struct {
	chain, wg, gate, lease bool
	quicTail               bool
	bridgeJump             string
	fragments              [len(bypassDestinations) + maxOverlayRules + 2]bool
}

func (t *Trial) fragment(i int) (saved, args string) {
	if i < len(bypassDestinations) {
		args = "-d " + bypassDestinations[i] + " -j RETURN"
		return args, args
	}
	i -= len(bypassDestinations)
	if i < len(t.overlay) {
		return t.overlay[i], t.overlay[i]
	}
	proto := [...]string{"tcp", "udp"}[i-len(t.overlay)]
	prefix := "-p " + proto + " -m set --match-set " + lease + " src -j MARK "
	return prefix + "--set-xmark " + mark + "/0xffffffff", prefix + "--set-mark " + mark
}

func (t *Trial) emptySet(name string, refs int) bool {
	info, err := t.run("ipset list " + name)
	if err != nil {
		return false
	}
	found := false
	for _, line := range strings.Split(info, "\n") {
		if strings.HasPrefix(line, "References:") {
			if found || strings.TrimSpace(strings.TrimPrefix(line, "References:")) != strconv.Itoa(refs) {
				return false
			}
			found = true
		}
	}
	if !found {
		return false
	}
	// Any member (even one about to expire) contributes another line.
	saved, err := t.run("ipset save " + name)
	return err == nil && gateHeader(saved, name)
}

func (t *Trial) inspectEmpty() (emptyRules, bool) {
	var s emptyRules
	for _, cmd := range []string{"ip -4 rule show", "ip -4 route show table " + table,
		"iptables -t filter -S FORWARD", "iptables -t nat -S POSTROUTING"} {
		out, err := t.run(cmd)
		if err != nil || cmd == "ip -4 route show table "+table && out != "" ||
			strings.Contains("\n"+out, "\n"+table+":") || strings.Contains(out, "lookup "+table) ||
			strings.Contains(out, mark) || strings.Contains(out, probe.TUNName) ||
			strings.Contains(out, chain) || strings.Contains(out, gate) || strings.Contains(out, lease) {
			return s, false
		}
	}
	sets, err := t.run("ipset list -n")
	if err != nil {
		return s, false
	}
	for _, name := range strings.Fields(sets) {
		switch name {
		case gate:
			s.gate = true
		case lease:
			s.lease = true
		default:
			if strings.Contains(name, gate) || strings.Contains(name, lease) ||
				strings.Contains(name, ruSet) || strings.Contains(name, profileSet) {
				return s, false
			}
		}
	}
	if !s.gate && !s.lease {
		return s, false
	}
	out, err := t.run("iptables -t mangle -S")
	if err != nil {
		return s, false
	}
	// iptables -S on Keenetic serializes the source before the interface.
	// Use a constant for comparison only. Never execute text from a listing.
	const savedJump = "-A PREROUTING -s " + shareCIDR + " -i " + shareDev +
		" -m set --match-set " + gate + " src -j " + chain
	const matchGate = " -m set --match-set " + gate + " src -j " + chain
	const prefix = "-A " + chain + " "
	next, leaseRefs := 0, 0
	marksAt := len(bypassDestinations) + len(t.overlay)
	expected := "-N " + chain
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			if !s.chain || !s.lease || s.quicTail {
				return s, false
			}
			if line == prefix+quicTail && next == marksAt+2 && s.fragments[marksAt+1] {
				s.quicTail = true
				expected += "\n" + line
				continue
			}
			for ; next < marksAt+2; next++ {
				saved, _ := t.fragment(next)
				if line == prefix+saved {
					break
				}
			}
			if next == marksAt+2 {
				return s, false
			}
			if next >= marksAt {
				leaseRefs++
			}
			s.fragments[next] = true
			expected += "\n" + line
			next++
			continue
		}
		switch line {
		case "-N " + chain:
			if s.chain {
				return s, false
			}
			s.chain = true
		case savedJump:
			if s.wg || !t.sharing || !s.gate {
				return s, false
			}
			s.wg = true
		case "-A PREROUTING -s " + t.scope + " -i br0" + matchGate:
			// Only the confirmed home bridge prefix, never another
			// subnet or a client-specific rule with a MAC address.
			p, e := netip.ParsePrefix(t.scope)
			if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() ||
				p.Bits() < 16 || p.Bits() > 30 || p.String() != t.scope || s.bridgeJump != "" || !s.gate {
				return s, false
			}
			s.bridgeJump = " -i br0 -s " + p.String() + matchGate
		default:
			for _, word := range []string{chain, gate, lease, mark, probe.TUNName, ruSet, profileSet} {
				if strings.Contains(line, word) {
					return s, false
				}
			}
		}
	}
	if next > 0 && (leaseRefs == 0 || s.wg || s.bridgeJump != "") {
		return s, false
	}
	if s.chain {
		list, e := t.run("iptables -t mangle -S " + chain)
		if e != nil || list != expected {
			return s, false
		}
		if s.quicTail {
			if _, e := t.run("iptables -t mangle -C " + chain + " " + quicTail); e != nil {
				return s, false
			}
		}
		for i, present := range s.fragments {
			if present {
				_, args := t.fragment(i)
				if _, e := t.run("iptables -t mangle -C " + chain + " " + args); e != nil {
					return s, false
				}
			}
		}
	}
	refs := 0
	for _, jump := range s.jumps() {
		if !s.chain {
			return s, false
		}
		if _, e := t.run("iptables -t mangle -C PREROUTING" + jump); e != nil {
			return s, false
		}
		refs++
	}
	return s, (!s.lease || t.emptySet(lease, leaseRefs)) && (!s.gate || t.emptySet(gate, refs))
}

func (s emptyRules) jumps() []string {
	var out []string
	if s.wg {
		out = append(out, wgJump)
	}
	if s.bridgeJump != "" {
		out = append(out, s.bridgeJump)
	}
	return out
}

// Called synchronously under the panel operation lock. No global flushes,
// no policy changes and no background maintenance. The kernel also refuses
// -X on a populated/referenced chain and destroy on a referenced set.
func (t *Trial) removeEmptyRules() bool {
	s, ok := t.inspectEmpty()
	if !ok {
		return false
	}
	if again, valid := t.inspectEmpty(); !valid || s != again {
		return false
	}
	for _, jump := range s.jumps() {
		if _, err := t.run("iptables -t mangle -D PREROUTING" + jump); err != nil {
			return false
		}
	}
	if s.chain {
		if s.quicTail && t.undo("iptables -t mangle -D "+chain+" "+quicTail) != nil {
			return false
		}
		for i, present := range s.fragments {
			if present {
				_, args := t.fragment(i)
				if t.undo("iptables -t mangle -D "+chain+" "+args) != nil {
					return false
				}
			}
		}
		if _, err := t.run("iptables -t mangle -X " + chain); err != nil {
			return false
		}
	}
	for _, name := range []string{lease, gate} {
		if name == lease && !s.lease || name == gate && !s.gate {
			continue
		}
		if !t.emptySet(name, 0) {
			return false
		}
		if _, err := t.run("ipset destroy " + name); err != nil {
			return false
		}
	}
	return true
}
