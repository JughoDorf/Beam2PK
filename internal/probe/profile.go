package probe

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Rebuild only supported balancing parameters. Never import listeners,
// file names, commands, credentials for probes, or LAN probe targets.
func (p *nativePlan) loadPolicy(raw []byte) error {
	var doc struct {
		Routing struct {
			Balancers []struct {
				Tag      string
				Strategy struct {
					Type     string
					Settings struct {
						Expected  int
						MaxRTT    string
						Baselines []string
						Tolerance float64
					}
				}
			}
		}
		BurstObservatory struct {
			PingConfig struct {
				Destination, Interval, Timeout, Connectivity string
				Sampling                                     int
			}
		}
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ErrProfile
	}
	if len(doc.Routing.Balancers) == 0 {
		return nil
	}
	q := doc.BurstObservatory.PingConfig
	u, e := url.Parse(q.Destination)
	interval, ie := time.ParseDuration(q.Interval)
	timeout, te := time.ParseDuration(q.Timeout)
	if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" || u.Path != "/generate_204" || u.RawPath != "" ||
		(u.Scheme != "https" && u.Scheme != "http") || q.Connectivity != "" || ie != nil || te != nil || interval < time.Minute || timeout < time.Second || timeout > 15*time.Second || q.Sampling < 1 || q.Sampling > 10 {
		return ErrProfile
	}
	host := strings.ToLower(u.Hostname())
	if !strings.HasSuffix(host, ".gstatic.com") && host != "cp.cloudflare.com" && host != "www.google.com" {
		return ErrProfile
	}
	p.ping = object{"destination": u.String(), "interval": q.Interval, "sampling": q.Sampling, "timeout": q.Timeout}
	p.load = map[string]object{}
	for _, b := range doc.Routing.Balancers {
		s := b.Strategy.Settings
		t, e := time.ParseDuration(s.MaxRTT)
		if b.Strategy.Type != "leastLoad" || e != nil || t <= 0 || s.Expected < 0 || s.Expected > 64 || s.Tolerance < 0 || s.Tolerance > 1 || len(s.Baselines) > 32 {
			return ErrProfile
		}
		for _, v := range s.Baselines {
			if n, e := time.ParseDuration(v); e != nil || n <= 0 {
				return ErrProfile
			}
		}
		p.load["balance:"+b.Tag] = object{"type": "leastLoad", "settings": object{"expected": s.Expected, "maxRTT": s.MaxRTT, "baselines": s.Baselines, "tolerance": s.Tolerance}}
	}
	return nil
}

// The first unconditional TCP rule is the path for ordinary HTTPS traffic.
// A fast auxiliary exit in the same profile cannot certify that group.
func (p *nativePlan) tcpGroup() string {
	for _, rule := range p.rules {
		network, _ := rule["network"].(string)
		if len(rule) != 3 || !slices.Contains(strings.Split(strings.ToLower(strings.ReplaceAll(network, " ", "")), ","), "tcp") {
			continue
		}
		key, _ := rule["outboundTag"].(string)
		if len(p.selectors[key]) > 0 || p.load[key] != nil {
			return key
		}
		// An explicit VLESS target is a group of one. Faster auxiliary
		// exits must not certify traffic fixed to that single target.
		for _, out := range p.outs {
			if out != nil && out["tag"] == key {
				return key
			}
		}
		break
	}
	return ""
}

func (p *nativePlan) eligibleExit(group string, i int) bool {
	return group == "" || slices.Contains(p.selectors[group], i) ||
		(i < len(p.outs) && p.outs[i] != nil && p.outs[i]["tag"] == group)
}

// Synthetic tags end with a delimiter because Xray selectors match prefixes.
func (p *nativePlan) balance(cfg object, preferred string, offset int) error {
	if len(p.load) == 0 {
		return nil
	}
	routing := cfg["routing"].(object)
	rules := routing["rules"].([]object)
	primary := p.tcpGroup()
	var bal []object
	var observed []string
	for key, strategy := range p.load {
		// In the normalized plan only rules reference groups. Selectors
		// and fallback tags are concrete exits, and health checks follow
		// the default TCP rule. An orphan needs neither probes nor a gate.
		if !slices.ContainsFunc(p.rules, func(rule object) bool { return rule["outboundTag"] == key }) {
			continue
		}
		var tags []string
		fallback := ""
		best := 0
		for _, idx := range p.selectors[key] {
			ms := p.timings[idx]
			if ms <= 0 {
				continue
			}
			name := p.outs[idx]["tag"].(string)
			tags = append(tags, name)
			if name == preferred || (fallback != preferred && (best == 0 || ms < best)) {
				fallback = name
				best = ms
			}
		}
		if fallback == "" || len(tags) == 0 {
			return ErrAccess
		}
		bind := func(rule object) {
			if len(tags) == 1 {
				rule["outboundTag"] = fallback
				return
			}
			delete(rule, "outboundTag")
			rule["balancerTag"] = key
		}
		if len(tags) > 1 {
			bal = append(bal, object{"tag": key, "selector": tags, "strategy": strategy, "fallbackTag": fallback})
			for _, name := range tags {
				if !slices.Contains(observed, name) {
					observed = append(observed, name)
				}
			}
		}
		if key == primary {
			// Preflight, rechecks and the watchdog must exercise the live
			// group. The inboundTag condition keeps probes local to SOCKS.
			for _, rule := range rules[:offset] {
				bind(rule)
			}
		}
		for j, rule := range p.rules {
			if rule["outboundTag"] == key {
				bind(rules[offset+j])
			}
		}
	}
	if len(bal) > 0 {
		routing["balancers"] = bal
		cfg["burstObservatory"] = object{"subjectSelector": observed, "pingConfig": p.ping}
	}
	return nil
}

func transparentXray(port int, mode string) object {
	in := object{"tag": "home-tproxy", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
		"settings":       object{"network": "tcp,udp", "followRedirect": true},
		"streamSettings": object{"sockopt": object{"tproxy": "tproxy"}}}
	// Global routing has no domain or protocol decisions on this inbound.
	// Sniffing remains necessary for regional, service and provider rules.
	if mode != "global" {
		in["sniffing"] = object{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
	}
	return in
}

func (s *localSession) DirectTCP() []netip.Prefix { return s.directTCP }

// Offload only unconditional, literal direct IPv4 entries. A previous rule
// for VPN or deny takes precedence. Uncertain matches stay inside Xray.
func (p *nativePlan) directTCP() []netip.Prefix {
	var exceptions, out []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, r := range p.rules {
		if r["network"] == "udp" {
			continue
		}
		direct := r["outboundTag"] == "local"
		ips, ok := r["ip"].([]string)
		if !ok || len(r) != 3 {
			if !direct {
				break
			}
			continue
		}
		for _, value := range ips {
			ip, e := netip.ParsePrefix(value)
			if e != nil {
				addr, err := netip.ParseAddr(value)
				if err != nil {
					if !direct {
						return out
					}
					continue
				}
				ip = netip.PrefixFrom(addr, addr.BitLen())
			}
			ip = ip.Masked()
			if !ip.Addr().Is4() {
				continue
			}
			if !direct {
				if len(exceptions) >= 128 {
					return out
				}
				exceptions = append(exceptions, ip)
				continue
			}
			if ip.Bits() < 8 || ip.Addr().IsPrivate() || !ip.Addr().IsGlobalUnicast() || seen[ip] {
				continue
			}
			conflict := false
			for _, prev := range exceptions {
				if ip.Overlaps(prev) {
					conflict = true
					break
				}
			}
			if !conflict {
				out = append(out, ip)
				seen[ip] = true
				if len(out) == 16000 {
					return out
				}
			}
		}
	}
	return out
}
