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
	Mode   string   `json:"mode"`
	Direct []string `json:"direct"`
	VPN    []string `json:"vpn"`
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
	return o.Mode == "global" || o.Mode == "ru"
}

// Normalize only literal domains and networks. Never pass raw Xray
// expressions, file references or a user-selected outbound tag to the core.
func (o RouteOptions) parse() ([2]destinations, error) {
	var parsed [2]destinations
	switch o.Mode {
	case "", "provider", "ru", "global", "custom":
	default:
		return parsed, ErrRoutes
	}
	if len(o.VPN)+len(o.Direct) > 128 {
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
				if !routeDomain(v) {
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

// Working on a copy keeps the original group selection and timings intact
// if the first exit fails and the session tries a different one.
func (r Runner) sessionPolicy(p *nativePlan, tag string) (nativePlan, error) {
	policy := *p
	lists, err := r.Routing.parse()
	if err != nil {
		return policy, err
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
	policy.domainStrategy = "AsIs"
	add("domain", []string{"full:localhost", "domain:local", "domain:lan", "domain:home.arpa"}, "local")
	routes[0]["inboundTag"] = []string{"local-client"}
	add("ip", []string{"10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}, "local")
	if r.Routing.Mode == "ru" {
		domains, e := routing.RegionalDomains()
		if e != nil {
			return policy, e
		}
		add("domain", domains, "local")
		ips, e := routing.RegionalPrefixes(filepath.Dir(r.executable))
		if errors.Is(e, os.ErrNotExist) && geoNames(filepath.Join(r.assetDir(), "geoip.dat"))["ru"] {
			ips = []string{"geoip:ru"}
		} else if e != nil {
			return policy, routing.ErrRegion
		}
		add("ip", ips, "local")
	}
	routes = append(routes, object{"type": "field", "network": "tcp,udp", "outboundTag": tag})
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
