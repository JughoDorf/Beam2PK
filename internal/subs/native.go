package subs

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// NativeExit links a single original outbound to a normalized node already
// approved for this profile. No nested proxy, socket override or file references.
type NativeExit struct {
	Node    Node
	Tag     string
	Options map[string]any
}

// JSON maps keep only the last occurrence of a key. For the one legacy
// flag we accept, require exactly one explicit false, even with escaped
// key names. Never forward a verification override to the core.
type disabledTLSOverride bool

func (seen *disabledTLSOverride) UnmarshalJSON(raw []byte) error {
	if *seen || string(raw) != "false" {
		return ErrFormat
	}
	*seen = true
	return nil
}

func stripTLSOverride(raw []byte, tls map[string]any) error {
	if _, present := tls["allowInsecure"]; !present {
		return nil
	}
	var check struct {
		StreamSettings struct {
			TLSSettings struct {
				AllowInsecure disabledTLSOverride
			}
		}
	}
	if json.Unmarshal(raw, &check) != nil || !check.StreamSettings.TLSSettings.AllowInsecure {
		return ErrFormat
	}
	delete(tls, "allowInsecure")
	return nil
}

// Some exporters serialize unused optional sections as null. Only omit
// known inactive sections. Unknown names still go through the allowlist.
func omitInactive(st map[string]any, n *Node) {
	omit := func(section string, active bool) {
		if !active && st[section] == nil {
			delete(st, section)
		}
	}
	omit("tlsSettings", n.TLS && n.Reality == nil)
	omit("realitySettings", n.Reality != nil)
	omit("tcpSettings", n.Network == "tcp")
	omit("rawSettings", n.Network == "tcp")
	omit("wsSettings", n.Network == "ws")
	omit("grpcSettings", n.Network == "grpc")
	omit("sockopt", false) // Non-null socket overrides are always forbidden.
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
		group, err := o.expand(nil, 1000)
		if err != nil || len(group) == 0 {
			return nil, ErrFormat
		}
		// Match multi-user/vnext settings to the same canonical identities
		// as the importer. Config reconstructs only the selected account.
		var n Node
		for _, candidate := range group {
			if !candidate.normalize() {
				continue
			}
			raw, _ := json.Marshal(candidate)
			key := sha256.Sum256(raw)
			candidate.Name = fmt.Sprintf("vless-%x", key[:8])
			if !known[candidate.Name] || len(group) > 1 && p.Pinned == "" {
				return nil, ErrFormat
			}
			if n.Name == "" || candidate.Name == p.Pinned {
				n = candidate
			}
		}
		if n.Name == "" {
			continue
		}
		tag, _ := x["tag"].(string)
		if !allowed(x, "protocol tag settings streamSettings mux") {
			return nil, ErrFormat
		}
		if x["protocol"] != "vless" {
			return nil, ErrFormat
		}
		st, _ := x["streamSettings"].(map[string]any)
		omitInactive(st, &n)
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
				if section == "tlsSettings" && stripTLSOverride(b, sub) != nil {
					return nil, ErrFormat
				}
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
		if mux := x["mux"]; mux == nil {
			delete(x, "mux")
		} else {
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
			if pin.Fingerprint != "" {
				opts["fingerprint"] = pin.Fingerprint
			}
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
