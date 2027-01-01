package probe

import (
	"maps"
	"slices"
	"strings"
)

// Only real router sessions, never the loopback health probes. The
// affirmative UI switch stores the exception so existing choices that
// predate this option default to blocking on the next manual connection.
func (r Runner) blockQUIC() bool {
	return r.Gateway && !r.LocalOnly && (r.phoneTUN != r.scopedTProxy) && r.Routing.CheckSelection && !r.Routing.AllowQUIC
}

// A kernel REJECT before sniffing cannot distinguish two domains on one
// CDN address. Intersect each VPN rule with UDP/443 at the same position.
// Leave the provider's earlier direct and deny decisions unchanged.
func (r Runner) quicXray(cfg object) {
	if !r.blockQUIC() {
		return
	}
	inbound := "home-tproxy"
	if r.phoneTUN {
		inbound = "phone-tun"
	}
	rt := cfg["routing"].(object)
	rules := rt["rules"].([]object)
	outs := cfg["outbounds"].([]object)
	vpn := map[string]bool{}
	for _, o := range outs {
		if tag, _ := o["tag"].(string); tag != "" && xrayPath(o) == pathVPN {
			vpn[tag] = true
		}
	}
	result := make([]object, 0, len(rules)+2)
	terminal := false
	for _, rule := range rules {
		tag, _ := rule["outboundTag"].(string)
		balance, _ := rule["balancerTag"].(string)
		match := vpn[tag] || balance != ""
		if tags, ok := rule["inboundTag"].([]string); ok && !slices.Contains(tags, inbound) {
			match = false
		}
		if proto, ok := rule["network"].(string); ok {
			switch strings.ToLower(strings.ReplaceAll(proto, " ", "")) {
			case "udp", "tcp,udp", "udp,tcp":
			default:
				match = false
			}
		}
		if ports, ok := rule["port"].(string); ok {
			if hit, known := port443(ports); !known || !hit {
				match = false
			}
		}
		if match {
			block := maps.Clone(rule)
			delete(block, "balancerTag")
			block["network"] = "udp"
			block["port"] = "443"
			block["inboundTag"] = []string{inbound}
			block["outboundTag"] = "deny"
			result = append(result, block)
			if block["domain"] == nil && block["ip"] == nil && block["protocol"] == nil && block["source"] == nil {
				terminal = true
			}
		}
		result = append(result, rule)
	}
	// IPIfNonMatch performs a second pass only if the first found no
	// match. A catch-all here would silently mask DIRECT IP exceptions.
	if !terminal && len(outs) > 0 && xrayPath(outs[0]) == pathVPN && rt["domainStrategy"] != "IPIfNonMatch" {
		result = append(result, object{"type": "field", "network": "udp", "port": "443", "inboundTag": []string{inbound}, "outboundTag": "deny"})
	}
	rt["rules"] = result
}

const quicMatch = "AND,((NETWORK,UDP),(DST-PORT,443)"

func (r Runner) quicMihomo(cfg object) {
	if !r.blockQUIC() {
		return
	}
	rules := cfg["rules"].([]string)
	result := make([]string, 0, len(rules)+1)
	for _, line := range rules {
		if line == "SRC-IP-CIDR,"+SmartSource+",selected-vless" {
			result = append(result, quicMatch+",(SRC-IP-CIDR,"+SmartSource+")),REJECT")
		}
		withoutFlag := strings.TrimSuffix(line, ",no-resolve")
		if spec, ok := strings.CutSuffix(withoutFlag, ",AUTO_OUT"); ok {
			switch {
			case spec == "MATCH":
				result = append(result, quicMatch+"),REJECT")
			case strings.HasPrefix(spec, "DOMAIN-SUFFIX,") || strings.HasPrefix(spec, "IP-CIDR,"):
				// no-resolve belongs to the IP predicate. After REJECT it
				// is interpreted as an outbound name by the AND parser.
				result = append(result, quicMatch+",("+spec+strings.TrimPrefix(line, withoutFlag)+")),REJECT")
			}
		}
		result = append(result, line)
	}
	cfg["rules"] = result
}
