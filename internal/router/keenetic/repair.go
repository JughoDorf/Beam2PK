package keenetic

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"beam2pk/internal/probe"
)

// A firmware table refresh may leave both packet gates, policy routing and
// mangle intact. Only the missing, doubly gated ACCEPTs can be added in place.
// No rule from an iptables listing is ever executed.
func (f *Forward) RepairFirewall(cause error) bool {
	if !(errors.Is(cause, errFilter) || errors.Is(cause, errNAT)) {
		return false
	}
	_, ok := f.RepairFirewallChecked(context.Background(), cause, func() bool { return true })
	return ok
}

// RepairFirewallChecked reports how many rules the panel added and whether
// the complete path was verified. Zero writes can mean the firmware itself
// restored the path. Do not describe a failed or partial repair as success.
// A firmware notification can arrive in the middle of a multi-table
// reload. A transient missing ingress, route or counter is never authority
// to add a rule. Recheck the whole path once with the ORIGINAL deadline.
func (f *Forward) RepairFirewallChecked(ctx context.Context, cause error, owns func() bool) (int, bool) {
	if f == nil || f.t == nil || owns == nil || !f.Valid() || !f.t.validNetwork() ||
		!f.t.isTUN() || f.t.policy.scope != "home" || ctx.Err() != nil {
		return 0, false
	}
	checkOnly := !errors.Is(cause, errFilter) && !errors.Is(cause, errNAT)
	if checkOnly && !errors.Is(cause, errIngress) && !errors.Is(cause, errWGPath) && !errors.Is(cause, errCounters) {
		return 0, false
	}
	return f.repairReload(ctx, checkOnly, func() bool { return owns() && f.t.tunReady() })
}

// All tables share one retry, even if a different snapshot is unavailable
// on the second pass. Rebuild the plan from scratch, never reuse missing
// entries observed before the firmware finished replacing a table.
func (f *Forward) repairReload(ctx context.Context, checkOnly bool, ownsPath func() bool) (int, bool) {
	ready := func() bool {
		return ctx.Err() == nil && f.Valid() && time.Until(f.until) > 6*time.Second && ownsPath()
	}
	if !ready() {
		return 0, false
	}
	added, err := f.t.repairOutputs(checkOnly, ready)
	if added != 0 || err != errReloadRead || !ready() || time.Until(f.until) < 7*time.Second {
		return added, err == nil && ready()
	}
	// Only a read failed, no mutations were attempted. Do not retry
	// after a failed gate check, a partial write or an ownership change.
	select {
	case <-ctx.Done():
		return 0, false
	case <-time.After(450 * time.Millisecond):
	}
	if !ready() {
		return 0, false
	}
	added, err = f.t.repairOutputs(checkOnly, ready)
	return added, err == nil && ready()
}

var errReloadRead = errors.New("Не удалось подтвердить правила во время обновления сетевого фильтра.")

func (t *Trial) activeGates() bool {
	for _, name := range []string{gate, lease} {
		if t.readGate(name, 6) != gateLive {
			return false
		}
	}
	return true
}

type gateState uint8

const (
	gateUnknown gateState = iota
	gateInvalid
	gateLive
)

// Only the two tiny hash:net sets, never the regional list. Repair requires
// the original exact format and six seconds of headroom. Normal renewal
// can use the same snapshot to prove both memberships in a shared TUN.
func (t *Trial) readGate(name string, minSeconds int) gateState {
	if name != lease && name != gate {
		return gateInvalid
	}
	raw, err := t.run("ipset save " + name)
	header, members, _ := strings.Cut(raw, "\n")
	if err != nil || !gateHeader(header, name) {
		return gateUnknown
	}
	needLAN, needPeer := true, t.shareTUN()
	state := gateLive
	for line := range strings.Lines(members) {
		var f [5]string
		if tproxyFields(line, f[:]) != len(f) || f[0] != "add" || f[1] != name || f[3] != "timeout" {
			return gateInvalid
		}
		seconds, e := strconv.Atoi(f[4])
		if e != nil || seconds < minSeconds || seconds > int(LeaseTime/time.Second) {
			return gateInvalid
		}
		switch {
		case needLAN && (f[2] == t.source() || t.client.IsValid() && f[2] == t.client.String()):
			needLAN = false
		case needPeer && f[2] == sharePeer:
			needPeer = false
		case needPeer && f[2] == shareCIDR:
			// Some serializers may retain /32. Use the original
			// membership checks for renewal only, never for repair.
			needPeer = false
			state = gateUnknown
		default:
			return gateInvalid
		}
	}
	if needLAN || needPeer {
		return gateInvalid
	}
	return state
}

func referencesTUN(line string) bool {
	for _, word := range []string{probe.TUNName, chain, gate, lease, mark, ruSet} {
		if strings.Contains(line, word) {
			return true
		}
	}
	return false
}

// Require the complete original home capture. This includes overlay
// exceptions, both MARKs and the exact ingress set. Never infer a new scope.
func (t *Trial) intactIngress() bool {
	listing, err := t.run("iptables -t mangle -S")
	if err != nil {
		return false
	}
	const suffix = " -m set --match-set " + gate + " src -j " + chain
	jumps := map[string]bool{"-A PREROUTING -s " + t.scope + " -i br0" + suffix: true}
	if t.shareTUN() {
		jumps["-A PREROUTING -s "+shareCIDR+" -i "+shareDev+suffix] = true
	}
	prefix := "-A " + chain + " "
	marksAt := len(bypassDestinations) + len(t.overlay)
	want := make([]string, 0, marksAt+5)
	want = append(want, "-N "+chain, prefix+"-m addrtype --dst-type LOCAL -j RETURN")
	for i := 0; i < marksAt+2; i++ {
		if i == marksAt && t.ruFile != "" {
			// Only the live capture knows whether the optional set was
			// installed. Never reconstruct it from a saved policy or disk.
			want = append(want, prefix+t.regionRule())
		}
		saved, _ := t.fragment(i)
		want = append(want, prefix+saved)
	}
	if t.rejectQUIC {
		want = append(want, prefix+quicTail)
	}
	for line := range strings.SplitSeq(listing, "\n") {
		switch {
		case jumps[line]:
			delete(jumps, line)
		case len(want) > 0 && line == want[0]:
			want = want[1:]
		case referencesTUN(line):
			return false
		}
	}
	if len(want) != 0 || len(jumps) != 0 {
		return false
	}
	route, e := t.run("ip -4 route get 192.0.2.8 from " + t.sampleAddr().String() + " iif br0 mark " + mark)
	return e == nil && tunLookup(route) && (!t.shareTUN() || wgTUNPath(t.run))
}

// Entware iptables -S emits source/destination first and normalizes states.
func savedOutput(op stage) string {
	_, s, _ := strings.Cut(op.undo, " -D ")
	s = strings.Replace(s, "ESTABLISHED,RELATED", "RELATED,ESTABLISHED", 1)
	fields := strings.Fields(s)
	for i, k := range fields {
		if (k == "-s" || k == "-d") && i > 1 && i+1 < len(fields) {
			value := fields[i+1]
			copy(fields[3:i+2], fields[1:i])
			fields[1], fields[2] = k, value
			break
		}
	}
	return "-A " + strings.Join(fields, " ")
}

func (t *Trial) missingOutputs() ([]stage, error) {
	var missing []stage
	// Only filter/nat outputs matter here. Avoid rebuilding every bypass
	// and both ingress commands on each firmware notification.
	plan := make([]stage, 0, 5)
	output := func(add, undo string) {
		if strings.HasPrefix(undo, "iptables -t filter ") || strings.HasPrefix(undo, "iptables -t nat ") {
			plan = append(plan, stage{add, undo})
		}
	}
	t.planTUNOutputs(output)
	if t.shareTUN() {
		t.addShareTUN(output)
	}
	for _, spec := range []struct{ table, base string }{{"filter", "FORWARD"}, {"nat", "POSTROUTING"}} {
		cmd := "iptables -t " + spec.table
		raw, err := t.run(cmd + " -S " + spec.base)
		if err != nil {
			// A failed read during an NDM reload is inconclusive. Discard
			// any partial plan. Invalid listings and duplicates below are
			// conflicts, never a reason to retry or install a rule.
			return nil, errReloadRead
		}
		policy, rules, _ := strings.Cut(raw, "\n")
		if policy != "-P "+spec.base+" ACCEPT" && policy != "-P "+spec.base+" DROP" {
			return nil, ErrConflict
		}
		pending := map[string]bool{}
		for _, op := range plan {
			if strings.HasPrefix(op.undo, cmd+" -D "+spec.base+" ") {
				pending[savedOutput(op)] = true
			}
		}
		for line := range strings.Lines(rules) {
			line = strings.TrimSuffix(line, "\n")
			if !referencesTUN(line) {
				continue
			}
			if !pending[line] {
				return nil, ErrConflict
			}
			delete(pending, line)
		}
		for _, op := range plan {
			if strings.HasPrefix(op.undo, cmd+" -D "+spec.base+" ") && pending[savedOutput(op)] {
				missing = append(missing, op)
			}
		}
	}
	return missing, nil
}

func (t *Trial) repairOutputs(checkOnly bool, sameSession func() bool) (int, error) {
	if !t.validNetwork() || !t.isTUN() || t.policy.scope != "home" ||
		(t.ruFile != "" && t.regionBase == nil) || len(t.directTCP) != 0 || !sameSession() {
		return 0, ErrConflict
	}
	missing, err := t.missingOutputs()
	if err != nil {
		return 0, err
	}
	if !t.intactIngress() {
		return 0, errReloadRead
	}
	if !t.activeGates() {
		return 0, ErrConflict
	}
	if _, _, ok := t.counts(); !ok {
		return 0, errReloadRead
	}
	if checkOnly && len(missing) > 0 {
		return 0, ErrHooks
	}
	added := 0
	for _, op := range missing {
		// A concurrent system recovery may have already filled the gap.
		check := strings.Replace(op.undo, " -D ", " -C ", 1)
		if _, e := t.run(check); e == nil {
			continue
		}
		if !t.activeGates() || !sameSession() {
			return added, ErrExpired
		}
		if _, e := t.run(op.add); e != nil {
			// A timed-out write may have reached the kernel. Do not retry
			// even when the first attempted addition did not acknowledge.
			return added, ErrHooks
		}
		added++
	}
	if added > 0 {
		if stillMissing, e := t.missingOutputs(); e != nil || len(stillMissing) != 0 || !t.intactIngress() {
			return added, ErrHooks
		}
	}
	if err := t.checkHooks(); err != nil {
		return added, err
	}
	if !sameSession() || !t.activeGates() {
		return added, ErrExpired
	}
	return added, nil
}
