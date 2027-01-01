package probe

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"beam2pk/internal/routing"
)

// RouteIssue refers to a one-based entry in the submitted list. Only send
// constant diagnostic text, never an address from the user's draft.
type RouteIssue struct {
	List   string `json:"list"`
	Row    int    `json:"row"`
	Reason string `json:"reason"`
}

// A conflict in a particular row requires a manual edit, just like
// other invalid route options. Retrying the same input cannot fix it.
func (e *RouteIssue) Unwrap() error { return ErrRoutes }

func (e *RouteIssue) Error() string {
	label := "Через VPN"
	if e.List == "direct" {
		label = "Напрямую"
	}
	return fmt.Sprintf("В списке «%s» строка %d. %s", label, e.Row, e.Reason)
}

// ValidateSelection is an additional check for new interactive requests only.
// Loading an existing policy or verifying its boot record must keep using
// Validate, even if a newer direct list now contains one of the user's sites.
func (o RouteOptions) ValidateSelection() error {
	if len(o.VPN)+len(o.Direct) > 128 {
		return ErrRoutes
	}
	if len(o.VPN) == 0 || o.Mode != "services" && o.Mode != "custom" {
		return nil
	}
	var regional []string
	var names []string
	var nets []netip.Prefix
	// Services put direct exceptions first. A manually entered VPN rule
	// wholly covered by them can never win. Preset exceptions remain legal.
	if o.Mode == "services" {
		for _, raw := range o.Direct {
			name, net := selectionTarget(raw)
			if net.IsValid() {
				nets = append(nets, net)
			} else if name != "" {
				names = append(names, name)
			}
		}
		sort.Slice(nets, func(i, j int) bool { return nets[i].Addr().Less(nets[j].Addr()) })
	}
	for i, raw := range o.VPN {
		name, net := selectionTarget(raw)
		if net.IsValid() {
			if bypassedNetwork(net) {
				return &RouteIssue{"vpn", i + 1, "Роутер всегда пропускает эту сеть напрямую. Уберите её из списка VPN."}
			}
			if o.Mode == "custom" {
				nets = append(nets, net)
			} else if entirelyCovered(net, nets) {
				return &RouteIssue{"vpn", i + 1, "Прямые исключения полностью перекрывают эту сеть. Уточните адреса."}
			}
			continue
		}
		if name == "" {
			return ErrRoutes
		}
		if o.Mode == "custom" {
			names = append(names, name)
			continue
		}
		for _, suffix := range names {
			if selectionSuffix(name, suffix) {
				return &RouteIssue{"vpn", i + 1, "Этот домен входит в прямые исключения. Уточните один из списков."}
			}
		}
		if regional == nil {
			var err error
			regional, err = routing.RegionalDomains()
			if err != nil {
				return err
			}
		}
		if reservedDomain(name) || directDomain(name, regional) {
			return &RouteIssue{"vpn", i + 1, "Для РФ, Steam и локальной сети действует прямой маршрут. Уберите этот адрес из списка VPN."}
		}
	}
	if o.Mode == "custom" {
		// VPN rules precede DIRECT for destinations of the same kind.
		// Narrower VPN exceptions in a larger direct range are intentional.
		sort.Slice(nets, func(i, j int) bool { return nets[i].Addr().Less(nets[j].Addr()) })
		for i, raw := range o.Direct {
			name, net := selectionTarget(raw)
			if name == "" && !net.IsValid() {
				return ErrRoutes
			}
			blocked := net.IsValid() && entirelyCovered(net, nets)
			for _, suffix := range names {
				if selectionSuffix(name, suffix) {
					blocked = true
					break
				}
			}
			if blocked {
				return &RouteIssue{"direct", i + 1, "Правила «Через VPN» полностью перекрывают этот адрес. Уточните один из списков."}
			}
		}
	}
	return nil
}

// Keep the original row numbers, unlike parse which de-duplicates and groups
// domains and IPs. Never include a raw input value in a diagnostic.
func selectionTarget(raw string) (string, netip.Prefix) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 254 {
		return "", netip.Prefix{}
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err == nil && p.Addr().Is4() && p == p.Masked() {
			return "", p
		}
		return "", netip.Prefix{}
	}
	if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
		return "", netip.PrefixFrom(ip, 32)
	}
	name := strings.TrimSuffix(strings.ToLower(s), ".")
	if !routeDomain(name) {
		return "", netip.Prefix{}
	}
	return name, netip.Prefix{}
}

func selectionSuffix(name, suffix string) bool {
	i := len(name) - len(suffix)
	return name == suffix || i > 0 && name[i-1] == '.' && name[i:] == suffix
}

func directDomain(name string, rules []string) bool {
	for _, rule := range rules {
		kind, suffix, _ := strings.Cut(rule, ":")
		if kind == "full" && name == suffix || kind == "domain" && selectionSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// Mirror the destination bypasses in internal/router/keenetic/trial.go.
// Only flag a prefix if every address in it bypasses interception.
func bypassedNetwork(p netip.Prefix) bool {
	for _, s := range [...]string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"} {
		if q := netip.MustParsePrefix(s); q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// The exclusive end of /0 needs 33 bits.
func ipv4Bounds(n netip.Prefix) (uint64, uint64) {
	a := n.Addr().As4()
	lo := uint64(binary.BigEndian.Uint32(a[:]))
	return lo, lo + (1 << (32 - n.Bits()))
}

func entirelyCovered(p netip.Prefix, rules []netip.Prefix) bool {
	cursor, end := ipv4Bounds(p)
	for _, n := range rules {
		lo, hi := ipv4Bounds(n)
		if lo > cursor {
			break
		}
		if hi >= end {
			return true
		}
		cursor = max(cursor, hi)
	}
	return false
}

// ValidateRegionalSelection uses the already verified IPv4 export loaded by
// sessionPolicy. It does not open files or expand a geoip:ru fallback.
func (o RouteOptions) ValidateRegionalSelection(ips []string) error {
	if o.Mode != "services" || len(o.VPN) == 0 || len(ips) == 0 || ips[0] == "geoip:ru" {
		return nil
	}
	return o.checkRegionalSelection(ips, nil)
}

// Xray already needs the IPv4 strings for its config. Mihomo only needs
// a conflict check. Walk the verified text once without a second index
// of thousands of strings. An unordered list can restart the same input.
type regionalInput struct {
	ipv4 []string
	text string
}

func (in regionalInput) prefixes(yield func(netip.Prefix) bool) {
	lines := slices.Values(in.ipv4)
	if in.ipv4 == nil {
		lines = strings.SplitSeq(strings.TrimSpace(in.text), "\n")
	}
	found := false
	for line := range lines {
		p, err := netip.ParsePrefix(line)
		if err != nil || p != p.Masked() || in.ipv4 != nil && !p.Addr().Is4() {
			yield(netip.Prefix{})
			return
		}
		if p.Addr().Is4() {
			found = true
			if !yield(p) {
				return
			}
		}
	}
	if !found {
		yield(netip.Prefix{})
	}
}

func (o RouteOptions) checkRegionalSelection(ipv4 []string, readText func() (string, error)) error {
	if len(o.VPN) > 128 {
		return ErrRoutes
	}
	type item struct {
		start, end uint64
		row        int
	}
	var candidates []item
	for i, raw := range o.VPN {
		if _, p := selectionTarget(raw); p.IsValid() {
			lo, hi := ipv4Bounds(p)
			candidates = append(candidates, item{lo, hi, i + 1})
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	// Only explicit IPv4 entries need the additional file for Mihomo.
	// Xray passes the validated addresses already used in its plan.
	ips := regionalInput{ipv4: ipv4}
	if readText != nil {
		raw, err := readText()
		if err != nil {
			return err
		}
		ips.text = raw
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].start < candidates[j].start })
	// Stream contiguous ranges from the ordered export. A /24 may be
	// covered by several smaller prefixes, but any gap keeps it selectable.
	first, next := 0, 0
	var start, end uint64
	check := func() {
		for next < len(candidates) && candidates[next].start < end {
			c := candidates[next]
			next++
			if c.start >= start && c.end <= end && (first == 0 || c.row < first) {
				first = c.row
			}
		}
	}
	for p := range ips.prefixes {
		if !p.IsValid() {
			return routing.ErrRegion
		}
		lo, hi := ipv4Bounds(p)
		if lo < start {
			// A differently ordered export cannot be swept safely. Reuse
			// the custom route checker without reordering the router data.
			return o.unorderedRegionalSelection(ips)
		}
		if lo > end {
			check()
			start = lo
		}
		end = max(end, hi)
	}
	check()
	if first != 0 {
		return regionalIssue(first)
	}
	return nil
}

func regionalIssue(row int) error {
	return &RouteIssue{"vpn", row, "Адрес целиком входит в сеть РФ. Уберите его из списка VPN, так как трафик пойдёт напрямую."}
}

func (o RouteOptions) unorderedRegionalSelection(ips regionalInput) error {
	size := len(ips.ipv4)
	if ips.ipv4 == nil {
		size = strings.Count(ips.text, "\n") + 1
	}
	rules := make([]netip.Prefix, 0, size)
	for p := range ips.prefixes {
		if !p.IsValid() {
			return routing.ErrRegion
		}
		rules = append(rules, p)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Addr().Less(rules[j].Addr()) })
	for i, raw := range o.VPN {
		if _, p := selectionTarget(raw); p.IsValid() && entirelyCovered(p, rules) {
			return regionalIssue(i + 1)
		}
	}
	return nil
}
