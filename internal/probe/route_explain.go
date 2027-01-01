package probe

import (
	"context"
	"hash/maphash"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Primary prediction for a public LAN destination on TCP/443, assuming a
// visible name and traffic already admitted to the core. The additional
// QUIC view never grants permission to run a probe.
type RouteExplanation struct {
	Host        string            `json:"host,omitempty"`
	Route       string            `json:"route"`
	Reason      string            `json:"reason"`
	Rule        int               `json:"rule,omitempty"`
	EarlierRule int               `json:"earlierRule,omitempty"`
	Proxy       *RouteExplanation `json:"proxy,omitempty"`     // one level, same host, local SOCKS5h
	QUIC        *RouteExplanation `json:"quic,omitempty"`      // LAN UDP/443 with a recognized name
	TCPNoName   *RouteExplanation `json:"tcpNoName,omitempty"` // LAN/443, only an unknown destination IP
	UDPNoName   *RouteExplanation `json:"udpNoName,omitempty"` // UDP/443, not proof of working QUIC
	// Unknown egress need not prevent an on-demand check if all
	// reachable choices are known to be non-blocking. Never exported.
	safeAlternatives bool
}

type RouteExplainer interface {
	ExplainRoutes(context.Context, []string) []RouteExplanation
}

// Session-specific hashes are for presentation only. No raw selectors,
// outbound names, credentials or user-entered queries live in this index.
// A rule beyond the budget cannot silently expose a later default.
const (
	maxRouteHosts   = 8
	maxRouteTerms   = 3072
	maxUDPTerms     = 256
	maxRouteClauses = 544
)

const (
	keyFull uint64 = iota << 62
	keySuffix
	keyCategory
	keyMask = 3 << 62
)

type routePath uint8

const (
	pathUnknown routePath = iota
	pathVPN
	pathDirect
	pathBlocked
	pathFallback
)

type routeCondition uint8

const (
	conditionNone routeCondition = iota
	conditionIP
	conditionOther
	conditionLimit
	conditionHidden
	conditionHiddenQUIC
	conditionCategory
)

// A single exclusion mask replaces the two inbound booleans. A rule for
// UDP must not affect either existing TCP prediction or its probe permission.
type routeView uint8

const (
	namedLAN routeView = 1 << iota
	namedProxy
	unnamedTCP
	unnamedUDP
	namedUDP
	allLAN = namedLAN | namedUDP | unnamedTCP | unnamedUDP
)

type routeClause struct {
	number, start, end uint16
	path               routePath
	condition          routeCondition
	// AND with other conditions, OR across the indexed domain list.
	domain  bool
	partial bool
	udpOnly bool
	skip    routeView
}

type routeIndex struct {
	seed     maphash.Seed
	rules    []routeClause
	terms    []uint64
	udpTerms []uint64
	fallback routePath
	visible  bool
	quic     bool
	proxy    bool
	// A SOCKS5h request initially has a name but no IP. These flags
	// apply only to Xray; Mihomo can also have a cached IP.
	nameFirst bool
	retryIP   bool
	geoPath   string
	geoInfo   os.FileInfo
}

func (ix *routeIndex) key(kind uint64, s string) uint64 {
	return maphash.String(ix.seed, s)&^keyMask | kind
}

func (ix *routeIndex) addName(rule *routeClause, kind uint64, name string) {
	rule.domain = true
	if len(ix.terms) == maxRouteTerms {
		rule.partial = true
		rule.condition = conditionLimit
		return
	}
	if !selectorName(name, kind == keyCategory) {
		rule.partial = true
		return
	}
	if len(ix.terms) == cap(ix.terms) {
		// Don't allocate a full regional list for a short profile.
		more := make([]uint64, len(ix.terms), min(maxRouteTerms, max(8, 2*len(ix.terms))))
		copy(more, ix.terms)
		ix.terms = more
	}
	ix.terms = append(ix.terms, ix.key(kind, strings.ToLower(name)))
}

func selectorName(name string, category bool) bool {
	if len(name) == 0 || len(name) > 253 || name[0] == '.' || name[len(name)-1] == '.' || strings.Contains(name, "..") {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || category && c == '_') {
			return false
		}
	}
	return true
}

func xrayPath(out object) routePath {
	switch out["protocol"] {
	case "vless":
		return pathVPN
	case "freedom":
		return pathDirect
	case "blackhole":
		return pathBlocked
	}
	return pathUnknown
}

// A malformed port condition may match. Do not ignore it.
func port443(s string) (match, known bool) {
	if len(s) > 2048 {
		return false, false
	}
	for part := range strings.SplitSeq(s, ",") {
		a, b, pair := strings.Cut(strings.TrimSpace(part), "-")
		low, e := strconv.ParseUint(a, 10, 16)
		if e != nil {
			return false, false
		}
		high := low
		if pair {
			high, e = strconv.ParseUint(b, 10, 16)
			if e != nil || high < low {
				return false, false
			}
		}
		if low <= 443 && 443 <= high {
			return true, true
		}
	}
	return false, true
}

func indexXrayRoutes(cfg object, assets string) *routeIndex {
	inputs, _ := cfg["inbounds"].([]object)
	var inbound string
	ix := &routeIndex{seed: maphash.MakeSeed()}
	for _, in := range inputs {
		tag, _ := in["tag"].(string)
		if tag == "local-client" && in["protocol"] == "socks" {
			ix.proxy = true
		}
		if tag != "phone-tun" && tag != "home-tproxy" {
			continue
		}
		if inbound != "" {
			return nil
		}
		inbound = tag
		sniff, _ := in["sniffing"].(object)
		kinds, _ := sniff["destOverride"].([]string)
		ix.visible = sniff["enabled"] == true && slices.Contains(kinds, "tls")
		ix.quic = sniff["enabled"] == true && slices.Contains(kinds, "quic")
	}
	if inbound == "" {
		return nil
	}
	outs, _ := cfg["outbounds"].([]object)
	if len(outs) == 0 {
		return nil
	}
	ix.fallback = xrayPath(outs[0])
	rt, _ := cfg["routing"].(object)
	ix.retryIP = rt["domainStrategy"] == "IPIfNonMatch"
	ix.nameFirst = ix.retryIP || rt["domainStrategy"] == "AsIs"
	rules, ok := rt["rules"].([]object)
	if !ok {
		return nil
	}
	ix.rules = make([]routeClause, 0, min(len(rules), maxRouteClauses))
	// A UDP-only list must not consume any TCP probe selector slots.
	// Share the session hash seed and the single geodata read.
	udp := routeIndex{seed: ix.seed}
	hasGeo := false
	for i, r := range rules {
		if i >= maxRouteClauses {
			ix.fallback = pathUnknown
			break
		}
		clause := routeClause{number: uint16(i + 1), start: uint16(len(ix.terms))}
		// This prediction concerns LAN devices, never the remote NAT peer.
		if src, ok := r["source"].([]string); ok && len(src) == 1 && src[0] == SmartSource {
			continue
		}
		if raw, set := r["inboundTag"]; set {
			if tags, ok := raw.([]string); ok && len(tags) > 0 {
				if !slices.Contains(tags, inbound) {
					clause.skip |= allLAN
				}
				if !slices.Contains(tags, "local-client") {
					clause.skip |= namedProxy
				}
				if clause.skip&allLAN != 0 && (clause.skip&namedProxy != 0 || !ix.proxy) {
					continue
				}
			} else {
				clause.condition = conditionOther
			}
		}
		if raw, ok := r["network"]; ok {
			val, _ := raw.(string)
			switch strings.ToLower(val) {
			case "udp,tcp", "tcp,udp":
			case "tcp":
				clause.skip |= unnamedUDP | namedUDP
			case "udp":
				if clause.skip&namedUDP != 0 {
					continue
				}
				clause.udpOnly = true
				clause.skip |= namedLAN | namedProxy | unnamedTCP
			default:
				clause.condition = conditionOther
			}
		}
		if raw, ok := r["port"]; ok {
			val, _ := raw.(string)
			match, known := port443(val)
			if known && !match {
				continue
			}
			if !known {
				clause.condition = conditionOther
			}
		}
		if tag, _ := r["outboundTag"].(string); tag != "" && r["balancerTag"] == nil {
			for _, out := range outs {
				if out["tag"] == tag {
					clause.path = xrayPath(out)
					break
				}
			}
		}
		for k := range r {
			switch k {
			case "type", "outboundTag", "inboundTag", "port", "network", "domain":
			case "ip":
				clause.condition = conditionIP
			default:
				if clause.condition == conditionNone {
					clause.condition = conditionOther
				}
			}
		}
		index, limit := ix, maxRouteTerms
		if clause.udpOnly {
			index, limit = &udp, maxUDPTerms
			clause.start = uint16(len(udp.terms))
		}
		if raw, ok := r["domain"]; ok {
			clause.domain = true
			names, _ := raw.([]string)
			if len(names) == 0 {
				clause.partial = true
			}
			for j, name := range names {
				if j >= limit || len(index.terms) >= limit {
					clause.condition, clause.partial = conditionLimit, true
					break
				}
				prefix, value, _ := strings.Cut(name, ":")
				switch prefix {
				case "domain":
					index.addName(&clause, keySuffix, value)
				case "full":
					index.addName(&clause, keyFull, value)
				case "geosite":
					index.addName(&clause, keyCategory, value)
					hasGeo = true
				default:
					clause.partial = true
				}
			}
		}
		clause.end = uint16(len(index.terms))
		ix.rules = append(ix.rules, clause)
	}
	ix.udpTerms = udp.terms
	if hasGeo && assets != "" {
		path := filepath.Join(assets, "geosite.dat")
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 64<<20 {
			ix.geoPath, ix.geoInfo = path, info
		}
	}
	return ix
}

func indexMihomoRoutes(cfg object) *routeIndex {
	rules, ok := cfg["rules"].([]string)
	if !ok {
		return nil
	}
	sniff, _ := cfg["sniffer"].(object)
	protocols, _ := sniff["sniff"].(object)
	tls, _ := protocols["TLS"].(object)
	ports, _ := tls["ports"].([]int)
	quic, _ := protocols["QUIC"].(object)
	udpPorts, _ := quic["ports"].([]int)
	ix := &routeIndex{seed: maphash.MakeSeed(), visible: sniff["enable"] == true && slices.Contains(ports, 443), rules: make([]routeClause, 0, min(len(rules), maxRouteClauses))}
	ix.quic = sniff["enable"] == true && slices.Contains(udpPorts, 443)
	mixed, _ := cfg["mixed-port"].(int)
	ix.proxy = mixed > 0 && mixed <= 65535
	for i, line := range rules {
		if i >= maxRouteClauses {
			break
		}
		clause := routeClause{number: uint16(i + 1), start: uint16(len(ix.terms))}
		// Only the explicit proxy sees the scoped loopback health rules.
		if rest, ok := strings.CutPrefix(line, quicMatch); ok {
			clause.skip |= namedLAN | namedProxy | unnamedTCP
			rest = strings.TrimSuffix(rest, ",no-resolve")
			if rest == "),REJECT" {
				line = "MATCH,REJECT"
			} else if spec, ok := strings.CutPrefix(rest, ",("); ok && strings.HasSuffix(spec, ")),REJECT") {
				line = strings.TrimSuffix(strings.TrimSuffix(spec, ")),REJECT"), ",no-resolve") + ",REJECT"
			}
		}
		const prefix = "AND,((SRC-IP-CIDR,127.0.0.1/32),("
		if strings.HasPrefix(line, "SRC-IP-CIDR,"+SmartSource+",") {
			continue
		}
		if pin, ok := strings.CutPrefix(line, prefix+"DOMAIN,"); ok && strings.HasSuffix(pin, ")),selected-vless") {
			if !ix.proxy {
				continue
			}
			clause.skip = allLAN
			line = "DOMAIN," + strings.TrimSuffix(pin, ")),selected-vless") + ",selected-vless"
		}
		kind, rest, _ := strings.Cut(line, ",")
		value, action, _ := strings.Cut(rest, ",")
		switch kind {
		case "MATCH":
			action = rest
		case "DOMAIN":
			ix.addName(&clause, keyFull, value)
		case "DOMAIN-SUFFIX":
			ix.addName(&clause, keySuffix, value)
		case "IP-CIDR", "IP-CIDR6", "GEOIP":
			clause.condition = conditionIP
		case "RULE-SET":
			clause.condition = conditionCategory
			if value == "ru-ips" {
				clause.condition = conditionIP
			} else if value == "ru-sites" {
				// The panel's ru-sites MRS has domain behavior only.
				clause.skip |= unnamedTCP | unnamedUDP
			}
		default:
			clause.condition = conditionOther
		}
		switch strings.TrimSuffix(action, ",no-resolve") {
		case "DIRECT":
			clause.path = pathDirect
		case "REJECT", "REJECT-DROP":
			clause.path = pathBlocked
		case "selected-vless", "PROXY":
			clause.path = pathVPN
		case "AUTO_OUT":
			clause.path = pathFallback
		}
		clause.end = uint16(len(ix.terms))
		ix.rules = append(ix.rules, clause)
	}
	return ix
}

func (s *localSession) ExplainRoutes(ctx context.Context, hosts []string) []RouteExplanation {
	if s == nil || s.process == nil || !s.Alive() {
		return nil
	}
	out := s.routes.explain(ctx, hosts)
	if ctx.Err() != nil || !s.Alive() {
		return nil
	}
	return out
}

func (ix *routeIndex) explain(ctx context.Context, hosts []string) []RouteExplanation {
	if len(hosts) == 0 || len(hosts) > maxRouteHosts || ctx.Err() != nil {
		return nil
	}
	out := make([]RouteExplanation, len(hosts))
	var names [maxRouteHosts]string
	for i, input := range hosts {
		out[i] = RouteExplanation{Route: "unknown", Reason: "Нужно открытое доменное имя без IP, пути и порта."}
		if len(input) > 254 {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(input, "."))
		if !routeDomain(name) {
			continue
		}
		names[i] = name
		out[i].Host = name
	}
	if ix == nil {
		for i, name := range names {
			if name != "" {
				out[i].Reason = "Нет данных о правилах активного ядра."
			}
		}
		return out
	}
	var geo map[uint64]geoOutcome
	// With no visible name every host shares the same two projections.
	// No DNS, packet observation or additional reads of the geo database.
	tcp := ix.project(0, nil, nil, unnamedTCP, false)
	udp := ix.project(0, nil, nil, unnamedUDP, false)
	for i, name := range names {
		if name == "" {
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		keys := map[uint64]bool{ix.key(keyFull, name): true}
		for label := name; label != ""; {
			keys[ix.key(keySuffix, label)] = true
			_, label, _ = strings.Cut(label, ".")
		}
		// Share the selector keys and a single bounded geosite read across
		// all hosts, both inbounds and Xray's optional second pass.
		lookup := func(term uint64) (geoOutcome, bool) {
			if geo == nil {
				geo = ix.lookupGeo(ctx, &names)
			}
			v, ok := geo[term]
			return v, ok
		}
		out[i] = ix.project(i, keys, lookup, namedLAN, false)
		out[i].Host = name
		out[i].TCPNoName, out[i].UDPNoName = &tcp, &udp
		q := ix.project(i, keys, lookup, namedUDP, false)
		out[i].QUIC = &q
		if ix.proxy {
			p := ix.project(i, keys, lookup, namedProxy, ix.nameFirst)
			if p.Rule == 0 && ix.retryIP {
				p = ix.project(i, keys, lookup, namedProxy, false)
			}
			out[i].Proxy = &p
		}
	}
	return out
}

func (ix *routeIndex) project(i int, keys map[uint64]bool, lookup func(uint64) (geoOutcome, bool), view routeView, skipIP bool) RouteExplanation {
	var pending routeClause
	unnamed := view == unnamedTCP || view == unnamedUDP
	conflict, unsafe := false, false
	uncertain := func(last routePath) RouteExplanation {
		return RouteExplanation{Route: "unknown", Rule: int(pending.number), Reason: pending.condition.reason(),
			safeAlternatives: !unnamed && !unsafe && last != pathUnknown && last != pathBlocked}
	}
	for _, rule := range ix.rules {
		if rule.skip&view != 0 || unnamed && rule.domain || skipIP && rule.condition == conditionIP {
			continue
		}
		match, why := true, rule.condition
		selector := uint64(keyMask) // no domain condition
		if rule.domain {
			match = false
			if view == namedLAN && !ix.visible || view == namedUDP && !ix.quic {
				if pending.number == 0 {
					pending = rule
					pending.condition = conditionHidden
					if view == namedUDP {
						pending.condition = conditionHiddenQUIC
					}
				}
				return uncertain(pathUnknown)
			}
			// A literal match is sufficient even with a GeoSite term in
			// the same OR-list. Avoid touching the drive in that case.
			list := ix.terms
			if rule.udpOnly {
				list = ix.udpTerms
			}
			terms := list[rule.start:rule.end]
			hasGeo, uncertain := false, false
			for _, term := range terms {
				if term&keyMask == keyCategory {
					hasGeo = true
				} else if keys[term] {
					match, selector = true, term&keyMask
					break
				}
			}
			if !match && hasGeo {
				for _, term := range terms {
					if term&keyMask != keyCategory {
						continue
					}
					v, ok := lookup(term)
					if ok && v.matches&(1<<i) != 0 {
						match, selector = true, keyCategory
						break
					}
					uncertain = uncertain || !ok || v.incomplete
				}
			}
			if !match {
				if uncertain {
					why = conditionCategory
				} else if !rule.partial {
					continue
				} else if why == conditionNone {
					why = conditionOther
				}
			}
		}
		if !match || why != conditionNone {
			if pending.number == 0 {
				pending = rule
				pending.condition = why
			}
			// Even after two possible routes disagree, a subsequent LAN
			// deny can still apply when neither condition matches. Follow
			// the candidates up to the first unconditional decision.
			conflict = conflict || pending.path != rule.path || pending.path == pathUnknown
			unsafe = unsafe || rule.path == pathUnknown || rule.path == pathBlocked
			continue
		}
		if pending.number != 0 && (conflict || pending.path != rule.path) {
			return uncertain(rule.path)
		}
		v := explainDecision(rule.path, int(rule.number), selector, pending.number != 0, view)
		v.EarlierRule = int(pending.number)
		return v
	}
	if pending.number != 0 {
		return uncertain(ix.fallback)
	}
	return explainDecision(ix.fallback, 0, keyMask, false, view)
}

func (c routeCondition) reason() string {
	switch c {
	case conditionIP:
		return "Решение зависит от IP назначения. В этой оценке IP неизвестен."
	case conditionHidden:
		return "Распознавание имени по TLS на этом входе не подтверждено."
	case conditionHiddenQUIC:
		return "Распознавание имени по QUIC на этом входе не подтверждено."
	case conditionLimit:
		return "Список превышает лимит локальной проверки."
	case conditionCategory:
		return "Результат зависит от категории, которую нельзя проверить локально."
	default:
		return "Маршрут зависит от дополнительного условия или протокола."
	}
}

func explainDecision(path routePath, number int, selector uint64, prior bool, view routeView) RouteExplanation {
	v := RouteExplanation{Route: "unknown", Rule: number}
	switch path {
	case pathDirect:
		v.Route = "direct"
	case pathBlocked:
		v.Route = "blocked"
	case pathVPN, pathFallback:
		v.Route = "vpn"
	default:
		v.Reason = "Однозначный выход в правилах не найден."
		return v
	}
	switch {
	case prior:
		v.Reason = "Маршрут совпадает у всех возможных правил. Точный номер неизвестен."
	case number == 0:
		v.Reason = "Выход ядра по умолчанию."
	case selector == keyFull:
		v.Reason = "Точное совпадение имени."
	case selector == keySuffix:
		v.Reason = "Совпадение домена или его поддомена."
	case selector == keyCategory:
		v.Reason = "Имя входит в категорию GeoSite."
	case view == unnamedUDP || view == namedUDP:
		v.Reason = "Общее правило для UDP/443."
	default:
		v.Reason = "Общее правило для TCP/443."
	}
	if path == pathFallback {
		v.Reason += " При сбое возможен прямой выход."
	}
	return v
}
