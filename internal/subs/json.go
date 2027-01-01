package subs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Only decode connection fields. Each remarks entry is one selectable profile.
type account struct{ ID, Flow, Encryption string }
type destination struct {
	Address string
	Port    serverPort
	Users   []account
	account
}
type cryptoOptions struct {
	ServerName, Fingerprint, PublicKey, ShortID, Password string
	ALPN                                                  []string
}

// encoding/json accepts case variants of a struct field and normally keeps
// the last value. Do not bind a server to whichever Host happened to be last.
type xrayWSHost struct {
	value string
	set   bool
}

func (h *xrayWSHost) UnmarshalJSON(raw []byte) error {
	var value string
	if json.Unmarshal(raw, &value) != nil || h.set && h.value != value {
		return ErrFormat
	}
	h.value, h.set = value, true
	return nil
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
			Path    string
			Host    xrayWSHost
			Headers struct{ Host xrayWSHost }
		}
		GRPCSettings struct {
			ServiceName, Authority string
			MultiMode              bool
		}
		TCPSettings, RawSettings struct{ Header struct{ Type string } }
	}
}
type document struct {
	Remarks   string
	Outbounds []outbound
}

// A JSON list of URI strings is not a native Xray configuration. Never
// mix the two types or route these links into the native settings path.
func (c *catalog) parseLinks(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return ErrFormat
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return ErrFormat
		}
		s, ok := t.(string)
		if !ok {
			return ErrFormat
		}
		if err := c.addLink(strings.TrimSpace(s)); err != nil {
			return err
		}
	}
	if t, err := d.Token(); err != nil || t != json.Delim(']') {
		return ErrFormat
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrFormat
	}
	return nil
}

func (o *outbound) expand(result []Node, limit int) ([]Node, error) {
	if o.Protocol != "vless" {
		return result, nil
	}
	if len(result) >= limit {
		return nil, ErrLimit
	}
	stream := o.StreamSettings
	var crypt cryptoOptions
	switch stream.Security {
	case "tls":
		crypt = stream.TLSSettings
	case "reality":
		crypt = stream.RealitySettings
		if crypt.PublicKey != "" && crypt.Password != "" && crypt.PublicKey != crypt.Password {
			return append(result, Node{}), nil
		}
	case "none", "":
	default:
		return append(result, Node{}), nil
	}
	if t := stream.TCPSettings.Header.Type; t != "" && t != "none" {
		return append(result, Node{}), nil
	}
	if t := stream.RawSettings.Header.Type; stream.Network == "raw" && t != "" && t != "none" {
		return append(result, Node{}), nil
	}
	dest := o.Settings.VNext
	if len(dest) == 0 {
		dest = []destination{o.Settings.destination}
	}
	var grpcBinding string
	if stream.Network == "grpc" {
		// Native Xray retains both fields even though Mihomo's provider
		// record cannot represent them. Bind explicit defaults as well:
		// an older catalog could have dropped a non-default authority.
		mode := byte(0)
		if stream.GRPCSettings.MultiMode {
			mode = 1
		}
		hash := sha256.New()
		hash.Write([]byte{mode})
		io.WriteString(hash, stream.GRPCSettings.Authority)
		grpcBinding = hex.EncodeToString(hash.Sum(nil)[:16])
	}
	for _, d := range dest {
		users := d.Users
		if len(users) == 0 {
			users = []account{d.account}
		}
		if len(users) > limit-len(result) {
			return nil, ErrLimit
		}
		for _, u := range users {
			if u.Encryption != "" && u.Encryption != "none" {
				result = append(result, Node{})
				continue
			}
			n := Node{Type: "vless", Host: d.Address, Port: int(d.Port), UUID: u.ID, Flow: u.Flow, Network: stream.Network,
				TLS: stream.Security == "tls", UDP: true, SNI: crypt.ServerName, Fingerprint: crypt.Fingerprint, ALPN: crypt.ALPN}
			switch stream.Network {
			case "ws":
				h := stream.WSSettings.Host.value
				if other := stream.WSSettings.Headers.Host.value; h != "" && other != "" && h != other {
					result = append(result, Node{})
					continue
				}
				if h == "" {
					h = stream.WSSettings.Headers.Host.value
				}
				n.WS = &WS{stream.WSSettings.Path, map[string]string{"Host": h}}
			case "grpc":
				n.GRPC = &GRPC{Service: stream.GRPCSettings.ServiceName, Binding: grpcBinding}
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
	return result, nil
}
func (c *catalog) parseJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	array := raw[0] == '['
	// Equal destinations need not imply equal DNS, routing or transport.
	// Keep only indices into the accepted profiles, never document copies.
	var docs map[[32]byte]int
	if array {
		docs = make(map[[32]byte]int)
		if _, err := d.Token(); err != nil {
			return ErrFormat
		}
	}
	for !array || d.More() {
		var doc document
		start := d.InputOffset()
		err := d.Decode(&doc)
		var typeErr *json.UnmarshalTypeError
		if err != nil && (!array || !errors.As(err, &typeErr) && err != ErrFormat) {
			return ErrFormat
		}
		// Native Xray needs the original object during this request only.
		// Share the input buffer instead of decoding every profile twice.
		rawProfile := bytes.TrimSpace(raw[start:d.InputOffset()])
		rawProfile = bytes.TrimSpace(bytes.TrimPrefix(rawProfile, []byte{','}))
		if len(rawProfile) == 0 || rawProfile[0] != '{' && !bytes.Equal(rawProfile, []byte("null")) {
			return ErrFormat
		}
		if err != nil {
			// Decode already consumed a complete JSON value. Never salvage
			// individual outbounds from a partially decoded profile.
			var label struct{ Remarks string }
			if json.Unmarshal(rawProfile, &label) == nil {
				if denial := refusalText(label.Remarks); denial != nil {
					return denial
				}
			}
			c.sub.Skipped++
			continue
		}
		var digest [32]byte
		if array {
			digest = sha256.Sum256(rawProfile)
			if i, ok := docs[digest]; ok && bytes.Equal(c.sub.Profiles[i].XrayJSON, rawProfile) {
				c.sub.Duplicates++
				continue
			}
		}
		var members []Node
		for i := range doc.Outbounds {
			members, err = doc.Outbounds[i].expand(members, 1000)
			if err != nil {
				return err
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
			if array {
				docs[digest] = before
			}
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
