package subs

import (
	"bytes"
	"encoding/json"
	"io"
)

// Only decode connection fields. Each remarks entry is one selectable profile.
type account struct{ ID, Flow, Encryption string }
type destination struct {
	Address string
	Port    int
	Users   []account
	account
}
type cryptoOptions struct {
	ServerName, Fingerprint, PublicKey, ShortID, Password string
	ALPN                                                  []string
}
type outbound struct {
	Protocol string
	Settings struct {
		VNext []destination
		destination
	}
	StreamSettings struct {
		Network, Security            string
		TLSSettings, RealitySettings cryptoOptions
		WSSettings                   struct {
			Path, Host string
			Headers    struct{ Host string }
		}
		GRPCSettings struct{ ServiceName string }
		TCPSettings  struct{ Header struct{ Type string } }
	}
}
type document struct {
	Remarks   string
	Outbounds []outbound
}

func (o outbound) expand() []Node {
	if o.Protocol != "vless" {
		return nil
	}
	stream := o.StreamSettings
	var crypt cryptoOptions
	switch stream.Security {
	case "tls":
		crypt = stream.TLSSettings
	case "reality":
		crypt = stream.RealitySettings
	case "none", "":
	default:
		return []Node{{}}
	}
	if t := stream.TCPSettings.Header.Type; t != "" && t != "none" {
		return []Node{{}}
	}
	dest := o.Settings.VNext
	if len(dest) == 0 {
		dest = []destination{o.Settings.destination}
	}
	var result []Node
	for _, d := range dest {
		users := d.Users
		if len(users) == 0 {
			users = []account{d.account}
		}
		for _, u := range users {
			if u.Encryption != "" && u.Encryption != "none" {
				result = append(result, Node{})
				continue
			}
			n := Node{Type: "vless", Host: d.Address, Port: d.Port, UUID: u.ID, Flow: u.Flow, Network: stream.Network,
				TLS: stream.Security == "tls", UDP: true, SNI: crypt.ServerName, Fingerprint: crypt.Fingerprint, ALPN: crypt.ALPN}
			switch stream.Network {
			case "ws":
				h := stream.WSSettings.Host
				if h == "" {
					h = stream.WSSettings.Headers.Host
				}
				n.WS = &WS{stream.WSSettings.Path, map[string]string{"Host": h}}
			case "grpc":
				n.GRPC = &GRPC{stream.GRPCSettings.ServiceName}
			}
			if stream.Security == "reality" {
				key := crypt.PublicKey
				if key == "" {
					key = crypt.Password
				}
				n.Reality = &Reality{key, crypt.ShortID}
			}
			result = append(result, n)
		}
	}
	return result
}
func (c *catalog) parseJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	array := raw[0] == '['
	if array {
		if _, err := d.Token(); err != nil {
			return ErrFormat
		}
	}
	for !array || d.More() {
		var doc document
		start := d.InputOffset()
		if d.Decode(&doc) != nil {
			return ErrFormat
		}
		// Native Xray needs the original object during this request only.
		// Share the input buffer instead of decoding every profile twice.
		rawProfile := bytes.TrimSpace(raw[start:d.InputOffset()])
		rawProfile = bytes.TrimSpace(bytes.TrimPrefix(rawProfile, []byte{','}))
		var members []Node
		for _, o := range doc.Outbounds {
			members = append(members, o.expand()...)
			if len(members) > 1000 {
				return ErrLimit
			}
		}
		if len(members) == 0 {
			c.sub.Skipped++
		}
		before := len(c.sub.Profiles)
		if err := c.add(doc.Remarks, members); err != nil {
			return err
		}
		if len(c.sub.Profiles) > before {
			c.sub.Profiles[before].XrayJSON = rawProfile
		}
		if !array {
			break
		}
	}
	if array {
		if end, err := d.Token(); err != nil || end != json.Delim(']') {
			return ErrFormat
		}
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrFormat
	}
	return nil
}
