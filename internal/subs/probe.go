package subs

import (
	"context"
	"encoding/hex"
	"net"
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
	var doc struct {
		Proxies []Node `yaml:"proxies"`
	}
	if yaml.NewDecoder(f).Decode(&doc) != nil || len(doc.Proxies) == 0 || len(doc.Proxies) > 1000 {
		return nil, ErrFormat
	}
	for i := range doc.Proxies {
		if !doc.Proxies[i].normalize() {
			return nil, ErrFormat
		}
	}
	return doc.Proxies, nil
}

// Resolve a node once and pin the IP used by the local core. Preserve the original TLS and WS names.
func Pin(ctx context.Context, n Node) (Node, error) {
	if !n.normalize() {
		return Node{}, ErrFormat
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", n.Host)
	if err != nil || len(ips) == 0 {
		return Node{}, ErrNetwork
	}
	chosen := ips[0].Unmap()
	for _, ip := range ips {
		if !public(ip) {
			return Node{}, ErrAddress
		}
		if !chosen.Is4() && ip.Unmap().Is4() {
			chosen = ip.Unmap()
		}
	}
	if n.TLS && n.SNI == "" {
		n.SNI = n.Host
	}
	if n.Network == "ws" {
		if n.WS == nil {
			n.WS = &WS{}
		}
		if n.WS.Headers["Host"] == "" {
			host := n.SNI
			if host == "" {
				host = n.Host
			}
			n.WS.Headers = map[string]string{"Host": host}
		}
	}
	n.Host = chosen.String()
	if n.Reality != nil && n.Fingerprint == "" {
		n.Fingerprint = "chrome"
	}
	return n, nil
}
