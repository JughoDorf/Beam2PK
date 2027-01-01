package subs

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"
)

// ProviderNodes reads only our typed provider file. It never accepts a path from the UI.
func (s *Subscription) ProviderNodes(dir string) ([]Node, error) {
	if _, err := hex.DecodeString(s.Provider); len(s.Provider) != 24 || err != nil {
		return nil, ErrFormat
	}
	f, err := os.Open(filepath.Join(dir, s.Provider, "sub_main.yaml"))
	if err != nil {
		return nil, ErrFormat
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	if prefix, _ := reader.Peek(len(providerPrefix)); string(prefix) == providerPrefix {
		nodes, err := readProvider(reader, len(s.Profiles))
		if err != nil || !s.membersPresent(len(nodes)) {
			return nil, ErrFormat
		}
		return s.restoreGRPCBindings(nodes)
	}
	var doc struct {
		Proxies []Node `yaml:"proxies"`
	}
	dec := yaml.NewDecoder(reader)
	if dec.Decode(&doc) != nil || dec.Decode(&struct{}{}) != io.EOF || len(doc.Proxies) == 0 || len(doc.Proxies) > 1000 || !s.membersPresent(len(doc.Proxies)) {
		return nil, ErrFormat
	}
	for i := range doc.Proxies {
		if !doc.Proxies[i].normalize() {
			return nil, ErrFormat
		}
	}
	return s.restoreGRPCBindings(doc.Proxies)
}

// Name alone is not sufficient. During credential rotation the UI matches
// the endpoint with both the name and UUID masked. Preserve the independent
// transport identity without adding private keys to a Mihomo provider file.
func (s *Subscription) restoreGRPCBindings(nodes []Node) ([]Node, error) {
	if len(s.GRPCBindings) == 0 {
		return nodes, nil
	}
	restored := 0
	for i := range nodes {
		n := &nodes[i]
		if n.GRPC == nil {
			continue
		}
		binding := s.GRPCBindings[n.Name]
		if len(binding) != 32 {
			return nil, ErrFormat
		}
		if _, err := hex.DecodeString(binding); err != nil {
			return nil, ErrFormat
		}
		n.GRPC.Binding = binding
		restored++
	}
	if restored != len(s.GRPCBindings) {
		return nil, ErrFormat
	}
	return nodes, nil
}

// Unlike imports, a stored generation must match every member index.
// Reject the entire file if any record or closing delimiter is missing.
func readProvider(r io.Reader, hint int) ([]Node, error) {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	want := func(token json.Token) bool {
		t, err := d.Token()
		return err == nil && t == token
	}
	if !want(json.Delim('{')) || !want("proxies") || !want(json.Delim('[')) {
		return nil, ErrFormat
	}
	nodes := make([]Node, 0, min(hint, 1000))
	for d.More() {
		var record providerNode
		if len(nodes) >= 1000 || d.Decode(&record) != nil {
			return nil, ErrFormat
		}
		n := record.node()
		if !n.normalize() {
			return nil, ErrFormat
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 || !want(json.Delim(']')) || !want(json.Delim('}')) {
		return nil, ErrFormat
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrFormat
	}
	return nodes, nil
}

// Resolve a node once and pin the IP used by the local core. Preserve the original TLS and WS names.
func Pin(ctx context.Context, n Node) (Node, error) {
	return (*EndpointDNS)(nil).Pin(ctx, n)
}

func pinTransport(n Node, chosen string) Node {
	if n.TLS && n.SNI == "" {
		n.SNI = n.Host
	}
	if n.Network == "ws" && (n.WS == nil || n.WS.Headers["Host"] == "") {
		host := n.SNI
		if host == "" {
			host = n.Host
		}
		var path string
		if n.WS != nil {
			path = n.WS.Path
		}
		n.WS = &WS{Path: path, Headers: map[string]string{"Host": host}}
	}
	n.Host = chosen
	if n.Reality != nil && n.Fingerprint == "" {
		n.Fingerprint = "chrome"
	}
	return n
}
