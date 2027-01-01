package probe

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"beam2pk/internal/routing"
)

// RouteOptions controls only the router session. No subscription document
// can change it, and it never changes how the isolated checks are routed.
type RouteOptions struct {
	AllowQUIC bool     `json:"allowQUIC,omitempty"`
	Mode      string   `json:"mode"`
	ChatVPN   bool     `json:"chatVPN,omitempty"`
	Direct    []string `json:"direct"`
	VPN       []string `json:"vpn"`
	Presets   []string `json:"presets,omitempty"`
	// Set only on a copy during interactive network activation.
	CheckSelection bool `json:"-"`
	// Set at launch only by the guarded, single-peer WG adapter.
	SmartPeer bool `json:"-"`
}

var ErrRoutes = errors.New("Проверьте режим и правила. Допустимо до 128 доменов, IPv4 или CIDR без URL и конфликтующих записей.")

type destinations struct {
	domains, ips []string
}

func (o RouteOptions) Validate() error {
	_, err := o.parse()
	return err
}

func (o RouteOptions) replacesProvider() bool {
	return o.Mode == "global" || o.Mode == "ru" || o.Mode == "services" || o.Mode == "smart"
}

// Normalize only literal domains and networks. Never pass raw Xray
// expressions, file references or a user-selected outbound tag to the core.
func (o RouteOptions) parse() ([2]destinations, error) {
	var parsed [2]destinations
	if o.ChatVPN && o.Mode != "provider" {
		return parsed, ErrRoutes
	}
	switch o.Mode {
	case "", "provider", "ru", "global", "custom", "services", "smart":
	default:
		return parsed, ErrRoutes
	}
	if len(o.VPN)+len(o.Direct) > 128 || !o.validPresets() || o.Mode == "ru" && len(o.VPN) != 0 {
		return parsed, ErrRoutes
	}
	seen := map[string]int{}
	for group, list := range [][]string{o.VPN, o.Direct} {
		for _, v := range list {
			v = strings.TrimSpace(v)
			if len(v) == 0 || len(v) > 254 {
				return parsed, ErrRoutes
			}
			addr, e := netip.ParseAddr(v)
			if e == nil && addr.Is4() {
				v += "/32"
			}
			ip := strings.Contains(v, "/")
			if ip {
				p, e := netip.ParsePrefix(v)
				if e != nil || !p.Addr().Is4() || p != p.Masked() {
					return parsed, ErrRoutes
				}
				v = p.String()
			} else {
				v = strings.TrimSuffix(strings.ToLower(v), ".")
				if !routeDomain(v) || group == 0 && o.Mode == "services" && reservedDomain(v) {
					return parsed, ErrRoutes
				}
				v = "domain:" + v
			}
			if prior, ok := seen[v]; ok {
				if prior != group {
					return parsed, ErrRoutes
				}
				continue
			}
			seen[v] = group
			dst := &parsed[group]
			if ip {
				dst.ips = append(dst.ips, v)
			} else {
				dst.domains = append(dst.domains, v)
			}
		}
	}
	catalog := serviceDomains
	if o.Mode == "smart" {
		catalog = smartDomains
	}
	for _, id := range o.Presets {
		for _, name := range catalog[id] {
			rule := "domain:" + name
			if o.Mode == "smart" && seen[rule] == 1 {
				return parsed, ErrRoutes
			}
			if _, ok := seen[rule]; !ok {
				parsed[0].domains = append(parsed[0].domains, rule)
				seen[rule] = 0
			}
		}
	}
	if o.Mode == "smart" {
		if e := smartConflicts(parsed); e != nil {
			return parsed, e
		}
	}
	return parsed, nil
}

func routeDomain(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, part := range labels {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz")
}

// Session-specific rules never mutate the provider plan.
func (r Runner) sessionPolicy(p *nativePlan, tag string) (nativePlan, error) {
	policy := *p
	policy.region = routing.RegionSource{}
	lists, err := r.Routing.parse()
	if err != nil {
		return policy, err
	}
	if r.Gateway && r.Routing.ChatVPN && !r.LocalOnly {
		if len(p.outs) != 1 || p.outs[0]["tag"] != tag || p.outs[0]["protocol"] != "vless" {
			return policy, ErrExitPolicy
		}
		// Keep every deny and all of the rules ahead of it in their original
		// order. Never move a block above a provider allow or bypass a block.
		pos := 0
		for i, rule := range p.rules {
			if rule["outboundTag"] == "deny" {
				pos = i + 1
			}
		}
		// The narrower chat option does not imply the AI services preset.
		// Leave API, platform, status and internal resolver traffic alone.
		names := []string{"domain:chatgpt.com", "domain:chat.openai.com", "full:auth.openai.com",
			"domain:oaistatic.com", "domain:oaiusercontent.com", "domain:oaistatsig.com", "domain:openaimerge.com"}
		rule := object{"type": "field", "domain": names, "network": "tcp,udp", "port": "443", "outboundTag": tag,
			"inboundTag": []string{"local-client", "phone-tun", "home-tproxy"}}
		policy.rules = make([]object, 0, len(p.rules)+1)
		policy.rules = append(policy.rules, p.rules[:pos]...)
		policy.rules = append(policy.rules, rule)
		policy.rules = append(policy.rules, p.rules[pos:]...)
		return policy, nil
	}
	if !r.Gateway || r.Routing.Mode == "" || r.Routing.Mode == "provider" {
		return policy, nil
	}
	var routes []object
	add := func(field string, values []string, to string) {
		if len(values) > 0 {
			routes = append(routes, object{"type": "field", field: values, "outboundTag": to})
		}
	}
	if r.Routing.Mode == "custom" {
		// Domains precede IPs. When ranges overlap prefer the VPN rule.
		next := p.tcpGroup()
		if next == "" {
			next = tag
		}
		add("domain", lists[0].domains, next)
		add("domain", lists[1].domains, "local")
		add("ip", lists[0].ips, next)
		add("ip", lists[1].ips, "local")
		if len(routes) > 0 {
			policy.rules = append(routes, p.rules...)
		}
		return policy, nil
	}
	// All managed modes keep the real local networks outside interception
	// in the kernel. Mirror that exception for the loopback SOCKS listener.
	policy.load, policy.ping, policy.selectors, policy.dns = nil, nil, nil, nil
	// No provider rule can select another outbound in a managed session.
	// Load only the manually selected exit in Xray.
	policy.outs = nil
	for _, out := range p.outs {
		if out != nil && out["tag"] == tag {
			policy.outs = []object{out}
			break
		}
	}
	if len(policy.outs) != 1 {
		return policy, ErrAccess
	}
	policy.domainStrategy = "AsIs"
	add("domain", []string{"full:localhost", "domain:local", "domain:lan", "domain:home.arpa"}, "local")
	routes[0]["inboundTag"] = []string{"local-client"}
	add("ip", []string{"10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}, "local")
	if r.Routing.Mode == "smart" {
		routes = append(routes, p.smartDeny...)
		if r.Routing.SmartPeer && r.phoneTUN && !r.LocalOnly {
			routes = append(routes, object{"type": "field", "inboundTag": []string{"phone-tun"}, "source": []string{SmartSource}, "network": "tcp,udp", "outboundTag": tag})
		}
		add("domain", lists[1].domains, "local")
		add("ip", lists[1].ips, "local")
	}
	if r.Routing.Mode == "ru" || r.Routing.Mode == "services" {
		domains, e := routing.RegionalDomains()
		if e != nil {
			return policy, e
		}
		domains = append(domains, routing.SteamDomains()...)
		add("domain", append(domains, lists[1].domains...), "local")
		ips, source, e := routing.RegionalPlan(filepath.Join(filepath.Dir(r.executable), "rules", "ru-lan.txt"))
		if errors.Is(e, os.ErrNotExist) && geoNames(filepath.Join(r.assetDir(), "geoip.dat"))["ru"] {
			ips = []string{"geoip:ru"}
		} else if e != nil {
			return policy, routing.ErrRegion
		}
		if r.Routing.CheckSelection {
			if err := r.Routing.ValidateRegionalSelection(ips); err != nil {
				return policy, err
			}
		}
		add("ip", append(ips, lists[1].ips...), "local")
		// In these two modes the regional list precedes all VPN rules.
		// geoip:ru has no pinned file, and custom entries stay in Xray.
		// Only the permanent managed TUN can pass the same list to Linux.
		// A temporary trial or profile-specific DNS action keeps it in Xray.
		if !r.LocalOnly && (!r.phoneTUN || r.Routing.CheckSelection && policy.dns == nil) {
			policy.region = source
		}
	}
	fallback := tag
	if r.Routing.Mode == "services" || r.Routing.Mode == "smart" {
		// Local-client health probes are pinned separately in startExit.
		// Recognized RU and Steam traffic retains precedence over a user CIDR.
		add("domain", lists[0].domains, tag)
		add("ip", lists[0].ips, tag)
		fallback = "local"
	}
	routes = append(routes, object{"type": "field", "network": "tcp,udp", "outboundTag": fallback})
	policy.rules = routes
	return policy, nil
}

// Never allow the previously failed endpoint back into a failover session.
// Mask its explicitly tagged rules, leaving unrelated selectors untouched.
func (p *nativePlan) excludeExit(name string) error {
	if name == "" {
		return nil
	}
	primary := p.tcpGroup()
	available := false
	for i, v := range p.exits {
		if p.outs[i] == nil {
			continue
		}
		if v.Node.Name != name {
			if p.eligibleExit(primary, i) {
				available = true
			}
			continue
		}
		for _, rule := range p.rules {
			if rule["outboundTag"] == p.outs[i]["tag"] {
				rule["outboundTag"] = "deny"
			}
		}
		p.outs[i] = nil
		p.pinIssues[i] = Failed
		delete(p.timings, i)
	}
	if !available {
		return ErrAccess
	}
	return nil
}
