package subs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// NativeExit links a single original outbound to a normalized node already
// approved for this profile. No nested proxy, socket override or file references.
type NativeExit struct {
	Node    Node
	Tag     string
	Options map[string]any
}

func (p Profile) NativeExits(nodes []Node) ([]NativeExit, error) {
	var d struct{ Outbounds []json.RawMessage }
	if json.Unmarshal(p.XrayJSON, &d) != nil || len(d.Outbounds) > 128 {
		return nil, ErrFormat
	}
	known := map[string]bool{}
	for _, i := range p.Members {
		if i < 0 || i >= len(nodes) {
			return nil, ErrFormat
		}
		known[nodes[i].Name] = true
	}
	var exits []NativeExit
	for _, b := range d.Outbounds {
		var o outbound
		var x map[string]any
		if json.Unmarshal(b, &o) != nil || json.Unmarshal(b, &x) != nil {
			return nil, ErrFormat
		}
		if o.Protocol != "vless" {
			continue
		}
		group := o.expand()
		if len(group) != 1 {
			return nil, ErrFormat
		}
		n := group[0]
		if !n.normalize() {
			continue
		}
		raw, _ := json.Marshal(n)
		key := sha256.Sum256(raw)
		n.Name = fmt.Sprintf("vless-%x", key[:8])
		if !known[n.Name] {
			return nil, ErrFormat
		}
		tag, _ := x["tag"].(string)
		if !allowed(x, "protocol tag settings streamSettings mux") {
			return nil, ErrFormat
		}
		if x["protocol"] != "vless" {
			return nil, ErrFormat
		}
		st, _ := x["streamSettings"].(map[string]any)
		if !allowed(st, "network security tcpSettings rawSettings tlsSettings realitySettings wsSettings grpcSettings") {
			return nil, ErrFormat
		}
		for section, fields := range map[string]string{
			"tlsSettings":     "serverName fingerprint alpn enableSessionResumption rejectUnknownSni",
			"realitySettings": "serverName fingerprint publicKey password shortId spiderX show",
			"tcpSettings":     "header", "rawSettings": "header", "wsSettings": "path host headers heartbeatPeriod",
			"grpcSettings": "serviceName authority multiMode idle_timeout health_check_timeout permit_without_stream initial_windows_size",
		} {
			if v, ok := st[section]; ok {
				sub, ok := v.(map[string]any)
				if !ok || !allowed(sub, fields) {
					return nil, ErrFormat
				}
				if section == "realitySettings" {
					delete(sub, "show")
				}
				if section == "tcpSettings" || section == "rawSettings" {
					if h, ok := sub["header"]; ok {
						header, ok := h.(map[string]any)
						if !ok || !allowed(header, "type") || header["type"] != "none" {
							return nil, ErrFormat
						}
					}
				}
				if section == "wsSettings" {
					if headers, ok := sub["headers"]; ok {
						h, ok := headers.(map[string]any)
						if !ok || !allowed(h, "Host host") {
							return nil, ErrFormat
						}
					}
				}
			}
		}
		if mux, ok := x["mux"]; ok {
			m, ok := mux.(map[string]any)
			if !ok || !allowed(m, "enabled concurrency xudpConcurrency xudpProxyUDP443") {
				return nil, ErrFormat
			}
			for _, k := range []string{"concurrency", "xudpConcurrency"} {
				if count, ok := m[k].(float64); ok && (count > 128 || count < -1) {
					return nil, ErrFormat
				}
			}
		}
		delete(x, "settings")
		exits = append(exits, NativeExit{n, tag, x})
	}
	if len(exits) == 0 || len(exits) > 64 {
		return nil, ErrFormat
	}
	return exits, nil
}

func allowed(obj map[string]any, names string) bool {
	for k := range obj {
		if k == "" || strings.ContainsAny(k, " \n\t") || !strings.Contains(" "+names+" ", " "+k+" ") {
			return false
		}
	}
	return true
}

// Construct the dial target from the verified node, not an untrusted JSON map.
func (v NativeExit) Config(pin Node, tag string) map[string]any {
	x := v.Options
	x["tag"] = tag
	x["settings"] = map[string]any{"address": pin.Host, "port": pin.Port, "id": pin.UUID, "encryption": "none", "flow": pin.Flow}
	st, _ := x["streamSettings"].(map[string]any)
	if st != nil {
		if pin.TLS {
			key := "tlsSettings"
			if pin.Reality != nil {
				key = "realitySettings"
			}
			opts, _ := st[key].(map[string]any)
			if opts == nil {
				opts = map[string]any{}
				st[key] = opts
			}
			opts["serverName"] = pin.SNI
		}
		if pin.WS != nil && pin.WS.Headers["Host"] != "" {
			ws, _ := st["wsSettings"].(map[string]any)
			if ws == nil {
				ws = map[string]any{}
				st["wsSettings"] = ws
			}
			ws["host"] = pin.WS.Headers["Host"]
		}
	}
	return x
}

// Provider DNS is used only in the explicitly chosen provider policy.
// Restrict resolvers to public literal IPs or HTTPS with pinned public hosts.
func NativeDNS(ctx context.Context, raw []byte) (map[string]any, error) {
	var cfg struct {
		DNS struct {
			Servers       []json.RawMessage
			QueryStrategy string
		}
	}
	if json.Unmarshal(raw, &cfg) != nil || len(cfg.DNS.Servers) > 8 {
		return nil, ErrFormat
	}
	if len(cfg.DNS.Servers) == 0 {
		return nil, nil
	}
	// Bound the entire DoH bootstrap, including repeated domain policies.
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	hosts := map[string][]string{}
	var servers []any
	for _, b := range cfg.DNS.Servers {
		var item struct {
			Address string
			Domains []string
		}
		if json.Unmarshal(b, &item.Address) != nil && json.Unmarshal(b, &item) != nil {
			return nil, ErrFormat
		}
		addr := item.Address
		if ip, e := netip.ParseAddr(addr); e == nil {
			if !public(ip) {
				return nil, ErrAddress
			}
		} else {
			u, e := url.Parse(addr)
			if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !validHost(u.Hostname()) || u.Port() != "" && u.Port() != "443" {
				return nil, ErrAddress
			}
			if _, e := netip.ParseAddr(u.Hostname()); e != nil && len(hosts[u.Hostname()]) == 0 {
				ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
				if e != nil || len(ips) == 0 {
					return nil, ErrAddress
				}
				for _, ip := range ips {
					if !public(ip) {
						return nil, ErrAddress
					}
					hosts[u.Hostname()] = append(hosts[u.Hostname()], ip.String())
				}
			}
		}
		if len(item.Domains) > 256 {
			return nil, ErrFormat
		}
		servers = append(servers, map[string]any{"address": addr, "domains": item.Domains})
	}
	return map[string]any{"servers": servers, "queryStrategy": cfg.DNS.QueryStrategy, "hosts": hosts}, nil
}
