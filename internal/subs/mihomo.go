package subs

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Only a top-level proxies collection denotes a Mihomo document. An Xray
// profile may contain that same word in a label or nested settings.
func mihomoObject(raw []byte) bool {
	if !bytes.Contains(raw, []byte("proxies")) {
		return false
	}
	var top struct{ Proxies json.RawMessage }
	return json.Unmarshal(raw, &top) != nil || top.Proxies != nil
}

func looksLikeYAML(raw []byte) bool {
	if !bytes.Contains(raw, []byte("proxies")) {
		return false
	}
	for len(raw) != 0 {
		line, rest, _ := bytes.Cut(raw, []byte{'\n'})
		raw = rest
		name, _, ok := bytes.Cut(line, []byte{':'})
		if ok {
			switch string(bytes.TrimSpace(name)) {
			case "proxies", "'proxies'", `"proxies"`:
				return true
			}
		}
	}
	return false
}

// Keep the outer document strict. A type mismatch in one list item must
// not prevent unrelated profiles from being imported.
func (c *catalog) parseMihomo(raw []byte) error {
	var input struct{ Proxies yaml.Node }
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&input); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return ErrFormat
	}
	list := &input.Proxies
	if list.Kind == yaml.AliasNode {
		list = list.Alias
	}
	if list == nil || list.Kind != yaml.SequenceNode {
		return ErrFormat
	}
	c.reserve(len(list.Content))
	for _, entry := range list.Content {
		if entry.Kind == yaml.AliasNode {
			entry = entry.Alias
		}
		if entry == nil || entry.Kind != yaml.MappingNode {
			c.sub.Skipped++
			continue
		}
		var record struct {
			Provider   providerNode `yaml:",inline"`
			SNI        string       `yaml:"sni"`
			Encryption string       `yaml:"encryption"`
		}
		record.Provider.UDP = true
		if entry.Decode(&record) != nil {
			// A malformed port can abort decoding before the name field.
			var title struct{ Name string }
			if entry.Decode(&title) == nil {
				record.Provider.Name = title.Name
			}
			if err := refusalText(record.Provider.Name); err != nil {
				return err
			}
			c.sub.Skipped++
			continue
		}
		n := record.Provider.node()
		n.Type = strings.ToLower(n.Type)
		n.Network = strings.ToLower(n.Network)
		if record.Encryption != "" && !strings.EqualFold(record.Encryption, "none") || record.SNI != "" && n.SNI != "" && n.SNI != record.SNI {
			n.Type = ""
		} else if n.SNI == "" {
			n.SNI = record.SNI
		}
		if err := c.add(n.Name, []Node{n}); err != nil {
			return err
		}
	}
	return nil
}

// Accept decimal strings from exporters without treating leading zeros
// as octal or rounding floating point values.
type serverPort int

func (p *serverPort) parse(s string) error {
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil || v == 0 {
		return ErrFormat
	}
	*p = serverPort(v)
	return nil
}

func (p *serverPort) UnmarshalJSON(raw []byte) error {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = raw[1 : len(raw)-1]
	}
	return p.parse(string(raw))
}

func (p *serverPort) UnmarshalYAML(v *yaml.Node) error {
	if v.Kind != yaml.ScalarNode || v.Tag != "!!str" && v.Tag != "!!int" {
		return ErrFormat
	}
	return p.parse(v.Value)
}

// Keep support for legacy, block-style sub_main.yaml. UDP defaults to on.
func (n *Node) UnmarshalYAML(v *yaml.Node) error {
	record := providerNode{UDP: true}
	if err := v.Decode(&record); err != nil {
		return err
	}
	*n = record.node()
	return nil
}

// Disk/import schema, deliberately independent of the JSON used for
// existing node fingerprints. Runtime-only Via is never serialized.
type providerNode struct {
	Name        string           `yaml:"name" json:"name"`
	Type        string           `yaml:"type" json:"type"`
	Host        string           `yaml:"server" json:"server"`
	Port        serverPort       `yaml:"port" json:"port"`
	UUID        string           `yaml:"uuid" json:"uuid"`
	Network     string           `yaml:"network" json:"network"`
	UDP         bool             `yaml:"udp" json:"udp"`
	TLS         bool             `yaml:"tls" json:"tls"`
	SNI         string           `yaml:"servername" json:"servername,omitempty"`
	Flow        string           `yaml:"flow" json:"flow,omitempty"`
	Fingerprint string           `yaml:"client-fingerprint" json:"client-fingerprint,omitempty"`
	ALPN        []string         `yaml:"alpn" json:"alpn,omitempty"`
	Reality     *providerReality `yaml:"reality-opts" json:"reality-opts,omitempty"`
	WS          *providerWS      `yaml:"ws-opts" json:"ws-opts,omitempty"`
	GRPC        *providerGRPC    `yaml:"grpc-opts" json:"grpc-opts,omitempty"`
}

type providerReality struct {
	Key   string `yaml:"public-key" json:"public-key"`
	Short string `yaml:"short-id" json:"short-id,omitempty"`
}
type providerWS struct {
	Path    string            `yaml:"path" json:"path,omitempty"`
	Headers map[string]string `yaml:"headers" json:"headers,omitempty"`
}
type providerGRPC struct {
	Service string `yaml:"grpc-service-name" json:"grpc-service-name,omitempty"`
	Binding string `yaml:"-" json:"-"`
}

func (p providerNode) node() Node {
	return Node{Name: p.Name, Type: p.Type, Host: p.Host, Port: int(p.Port), UUID: p.UUID,
		Network: p.Network, UDP: p.UDP, TLS: p.TLS, SNI: p.SNI, Flow: p.Flow, Fingerprint: p.Fingerprint,
		ALPN: p.ALPN, Reality: (*Reality)(p.Reality), WS: (*WS)(p.WS), GRPC: (*GRPC)(p.GRPC)}
}

func recordFor(n *Node) providerNode {
	return providerNode{Name: n.Name, Type: n.Type, Host: n.Host, Port: serverPort(n.Port), UUID: n.UUID,
		Network: n.Network, UDP: n.UDP, TLS: n.TLS, SNI: n.SNI, Flow: n.Flow, Fingerprint: n.Fingerprint,
		ALPN: n.ALPN, Reality: (*providerReality)(n.Reality), WS: (*providerWS)(n.WS), GRPC: (*providerGRPC)(n.GRPC)}
}
