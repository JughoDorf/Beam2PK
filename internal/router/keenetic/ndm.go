package keenetic

import (
	"context"
	"strconv"
	"strings"
	"time"

	"beam2pk/internal/probe"
)

// A plan consists entirely of commands from the already admitted session.
// No arguments from NDM, iptables listings or disk are ever executed.
type reloadPlan struct {
	routes, outputs, chainOps, jumps []stage
}

func (p reloadPlan) empty() bool {
	return len(p.routes)+len(p.outputs)+len(p.chainOps)+len(p.jumps) == 0
}

// Accept just the formats seen on Hopper. A different owner of table 218,
// another mark selector or a duplicate makes the whole snapshot ineligible.
func (t *Trial) routeGaps(plan []stage) ([]stage, bool) {
	routes, e := t.run("ip -4 route show table " + table)
	if e != nil {
		return nil, false
	}
	rules, e := t.run("ip -4 rule show")
	if e != nil || strings.TrimSpace(rules) == "" {
		return nil, false
	}
	route := strings.Join(strings.Fields(routes), " ")
	if route != "" && route != "default dev "+probe.TUNName+" scope link" && route != "default dev "+probe.TUNName {
		return nil, false
	}
	expected := map[string]bool{}
	key := func(src, iface string) string {
		return table + ": from " + strings.TrimSuffix(src, "/32") + " fwmark " + mark + " iif " + iface + " lookup " + table
	}
	lan := key(t.source(), "br0")
	peer := key(shareCIDR, shareDev)
	expected[lan] = true
	if t.shareTUN() {
		expected[peer] = true
	}
	for line := range strings.Lines(rules) {
		line = strings.Join(strings.Fields(line), " ")
		pref, body, ok := strings.Cut(line, ": ")
		if _, err := strconv.ParseUint(pref, 10, 32); !ok || err != nil || body == "" {
			return nil, false
		}
		if expected[line] {
			delete(expected, line)
			continue
		}
		if pref == table || strings.Contains(line, "lookup "+table) || strings.Contains(line, "table "+table) || strings.Contains(line, mark) {
			return nil, false
		}
	}
	var missing []stage
	for _, op := range plan {
		switch {
		case strings.HasPrefix(op.add, "ip -4 route add ") && route == "":
			missing = append(missing, op)
		case strings.HasPrefix(op.add, "ip -4 rule add "):
			want := lan
			if op.add == "ip -4 rule add"+wgPolicy {
				want = peer
			}
			if expected[want] {
				missing = append(missing, op)
			}
		}
	}
	return missing, true
}

// The chain is either intact in its original order, or entirely absent.
// Never flush or append to a partially populated or foreign chain.
func (t *Trial) ingressGaps(plan []stage, p *reloadPlan) bool {
	raw, e := t.run("iptables -t mangle -S")
	if e != nil || !strings.HasPrefix(raw, "-P PREROUTING ") {
		return false
	}
	const m = "iptables -t mangle "
	var body []stage
	jumps := map[string]stage{}
	for _, op := range plan {
		switch {
		case op.add == m+"-N "+chain || strings.HasPrefix(op.add, m+"-A "+chain+" "):
			body = append(body, op)
		case strings.HasPrefix(op.add, m+"-A PREROUTING "):
			line := savedOutput(op)
			if before, mac, ok := strings.Cut(line, ingressMAC); ok && len(mac) >= 17 {
				line = before + ingressMAC + strings.ToUpper(mac[:17]) + mac[17:]
			}
			if _, exists := jumps[line]; exists {
				return false
			}
			jumps[line] = op
		}
	}
	if len(body) < 4 || len(jumps) == 0 {
		return false
	}
	seen := 0
	attached := false
	for line := range strings.SplitSeq(raw, "\n") {
		if !referencesTUN(line) {
			continue
		}
		if _, ok := jumps[line]; ok {
			delete(jumps, line)
			attached = true
			continue
		}
		if seen >= len(body) {
			return false
		}
		want := strings.TrimPrefix(body[seen].add, m)
		want = strings.Replace(want, " -j MARK --set-mark "+mark, " -j MARK --set-xmark "+mark+"/0xffffffff", 1)
		if line != want {
			return false
		}
		seen++
	}
	if seen == 0 && !attached {
		p.chainOps = body
	} else if seen != len(body) {
		return false
	}
	for _, op := range jumps {
		p.jumps = append(p.jumps, op)
	}
	return true
}

func (t *Trial) reloadSnapshot(plan []stage) (reloadPlan, string) {
	var p reloadPlan
	var ok bool
	if p.routes, ok = t.routeGaps(plan); !ok {
		return p, "route"
	}
	if !t.ingressGaps(plan, &p) {
		return p, "ingress"
	}
	outputs, e := t.missingOutputs()
	if e != nil {
		return p, "output"
	}
	p.outputs = outputs
	return p, ""
}

// SyncTUN executes under the panel session lock. It never closes gates,
// extends a lease, restarts an engine or probes the provider. A failed
// verification is left to the next independent watchdog check.
func (f *Forward) SyncTUN(ctx context.Context, owns func() bool) (added int, failure string) {
	return f.syncTUN(ctx, owns, false)
}

// If no NDM callback arrived, a wrong lookup alone is not proof of a
// missing rule. Only the exact session plan may be used. On this path the
// firewall, ingress, NAT, scope and packet gates must already be intact.
func (f *Forward) RestoreTUNRoute(ctx context.Context, cause error, owns func() bool) (int, bool) {
	if !TUNLookupFailed(cause) {
		return 0, false
	}
	n, why := f.syncTUN(ctx, owns, true)
	return n, why == ""
}

func (f *Forward) syncTUN(ctx context.Context, owns func() bool, routesOnly bool) (added int, failure string) {
	if f == nil || f.t == nil || owns == nil || !f.t.validNetwork() || !f.t.isTUN() || len(f.t.directTCP) != 0 {
		return 0, "owner"
	}
	t := *f.t
	if t.ruFile != "" && t.regionBase == nil {
		return 0, "owner"
	}
	t.run = func(line string) (string, error) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return executeContext(ctx, line)
	}
	safe := func() bool {
		return ctx.Err() == nil && f.Valid() && time.Until(f.until) > 6*time.Second && owns() && t.tunReady()
	}
	if !safe() || t.Available() != nil {
		return 0, "owner"
	}
	added, failure = t.reconcileTUN(safe, routesOnly)
	// Partial writes can invalidate counters, too. Never carry a UDP
	// baseline across an unconfirmed generation of packet rules.
	if added > 0 {
		f.epoch++
	}
	return added, failure
}

func (t *Trial) reconcileTUN(safe func() bool, routesOnly bool) (added int, failure string) {
	if !safe() {
		return 0, "owner"
	}
	plan := t.plan()
	gaps, why := t.reloadSnapshot(plan)
	if why != "" {
		return 0, why
	}
	if routesOnly && len(gaps.outputs)+len(gaps.chainOps)+len(gaps.jumps) != 0 {
		return 0, "changed"
	}
	// Each group checks both live gates before writing. An intact plan
	// needs only the final pair of reads before the route verification.
	if !gaps.empty() {
		// Never attach a jump until the complete body and egress exist.
		for i, group := range [][]stage{gaps.routes, gaps.outputs, gaps.chainOps, gaps.jumps} {
			if len(group) == 0 {
				continue
			}
			if !safe() || !t.activeGates() {
				return added, "gates"
			}
			if i == 3 {
				// Never attach clients to an incomplete or concurrently
				// replaced chain. Recheck all dependencies before the jump.
				fresh, why := t.reloadSnapshot(plan)
				if why != "" || len(fresh.routes)+len(fresh.outputs)+len(fresh.chainOps) != 0 {
					return added, "changed"
				}
				group = fresh.jumps
			}
			for _, op := range group {
				if !safe() {
					return added, "owner"
				}
				switch {
				case strings.HasPrefix(op.add, "ip -4 "):
					fresh, ok := t.routeGaps(plan)
					if !ok {
						return added, "route"
					}
					missing := false
					for _, r := range fresh {
						if r == op {
							missing = true
							break
						}
					}
					if !missing {
						continue
					}
				case strings.HasPrefix(op.undo, "iptables ") && strings.Contains(op.undo, " -D "):
					if _, e := t.run(strings.Replace(op.undo, " -D ", " -C ", 1)); e == nil {
						continue
					}
				}
				if !safe() {
					return added, "owner"
				}
				if _, e := t.run(op.add); e != nil {
					return added, "write"
				}
				added++
			}
		}
		again, why := t.reloadSnapshot(plan)
		if why != "" {
			return added, why
		}
		if !again.empty() {
			return added, "changed"
		}
	}
	if !safe() || !t.activeGates() {
		return added, "gates"
	}
	route, e := t.run("ip -4 route get 192.0.2.8 from " + t.sampleAddr().String() + " iif br0 mark " + mark)
	if e != nil || !tunLookup(route) || t.shareTUN() && !wgTUNPath(t.run) {
		return added, "lookup"
	}
	if _, _, ok := t.counts(); !ok || !safe() {
		return added, "counters"
	}
	return added, ""
}
