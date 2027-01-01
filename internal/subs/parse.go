package subs

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxBody = 5 << 20

var ErrDenied = errors.New("Провайдер ограничил доступ. Проверьте устройство в личном кабинете.")
var ErrExpired = errors.New("Истёк срок подписки.")
var ErrFormat = errors.New("Нет совместимых VLESS-узлов. Проверьте формат и транспорт.")
var ErrLimit = errors.New("Лимит импорта — 5 МБ и 1000 профилей или узлов.")

func Label(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, s))
	if strings.Contains(s, "://") {
		return ""
	}
	// Avoid converting an entire provider-supplied label into []rune.
	// Clone short slices so a single name cannot retain a large payload.
	count := 0
	for i := range s {
		if count == 90 {
			return strings.Clone(s[:i])
		}
		count++
	}
	return strings.Clone(s)
}
func country(s string) (string, string) {
	r := []rune(s)
	if len(r) > 1 && r[0] >= 0x1f1e6 && r[0] <= 0x1f1ff && r[1] >= 0x1f1e6 && r[1] <= 0x1f1ff {
		return string([]rune{r[0] - 0x1f1e6 + 'A', r[1] - 0x1f1e6 + 'A'}), strings.TrimSpace(string(r[2:]))
	}
	return "", s
}
func decode(s string) ([]byte, error) { return decodeBytes([]byte(s)) }
func decodeBytes(src []byte) ([]byte, error) {
	// Both decoders already ignore CR/LF. Wrapped URL-safe subscriptions
	// need no extra buffer either. Only normalize on a decoding failure.
	enc := base64.RawStdEncoding
	if bytes.ContainsAny(src, "-_") {
		enc = base64.RawURLEncoding
	}
	b := make([]byte, enc.DecodedLen(len(src)))
	n, err := enc.Decode(b, bytes.TrimRight(src, "=\r\n"))
	if err != nil && (bytes.IndexFunc(src, unicode.IsSpace) >= 0 || enc == base64.RawURLEncoding && bytes.ContainsAny(src, "+/")) {
		src = bytes.Map(func(r rune) rune {
			switch r {
			case '-':
				return '+'
			case '_':
				return '/'
			}
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, src)
		n, err = base64.RawStdEncoding.Decode(b, bytes.TrimRight(src, "="))
	}
	return b[:n], err
}
func trimPayload(raw []byte) []byte {
	return bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xef, 0xbb, 0xbf}))
}
func validHost(h string) bool {
	if a, e := netip.ParseAddr(h); e == nil {
		return public(a)
	}
	if len(h) > 253 || h == "" || strings.ContainsAny(h, " /\\@:#?%") || !strings.Contains(h, ".") {
		return false
	}
	for _, part := range strings.Split(h, ".") {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, r := range part {
			if !(r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
				return false
			}
		}
	}
	return true
}
func (n *Node) normalize() bool {
	if n.Type != "vless" || !validHost(n.Host) || n.Port < 1 || n.Port > 65535 {
		return false
	}
	id := strings.ReplaceAll(n.UUID, "-", "")
	if len(id) != 32 {
		return false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return false
	}
	n.UUID = strings.ToLower(id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:])
	if len(n.SNI) > 253 || len(n.Fingerprint) > 64 || len(n.ALPN) > 12 {
		return false
	}
	switch n.Network {
	case "", "raw", "tcp":
		n.Network = "tcp"
		n.WS = nil
		n.GRPC = nil
	case "ws":
		n.GRPC = nil
		if n.WS != nil {
			if len(n.WS.Path) > 4096 {
				return false
			}
			host, hasHost := "", false
			for key, value := range n.WS.Headers {
				if strings.EqualFold(key, "Host") {
					if hasHost && host != value {
						return false
					}
					host, hasHost = value, true
				}
			}
			// A value copy of Node still shares WS with other profile
			// aliases. Keep canonical headers read-only. Copy on change.
			if host == "" && n.WS.Headers != nil {
				n.WS = &WS{Path: n.WS.Path}
			} else if host != "" && (len(n.WS.Headers) != 1 || n.WS.Headers["Host"] != host) {
				n.WS = &WS{Path: n.WS.Path, Headers: map[string]string{"Host": host}}
			}
		}
	case "grpc":
		n.WS = nil
	default:
		return false
	}
	if n.Reality != nil {
		k, e := decode(n.Reality.Key)
		if e != nil || len(k) != 32 || len(n.Reality.Short) > 16 {
			return false
		}
		if _, e = hex.DecodeString(n.Reality.Short); e != nil {
			return false
		}
		n.TLS = true
	}
	if n.Flow != "" && (n.Flow != "xtls-rprx-vision" || n.Network != "tcp" || !n.TLS) {
		return false
	}
	return true
}

type alias struct {
	index int
	label string
}
type catalog struct {
	labels map[alias]bool
	sub    Subscription
	ids    map[[32]byte]int
	names  map[string]int
}

// Size the working set once for typical lists. This is only a capacity
// hint, never a reason to trust counts supplied by the provider.
func (c *catalog) reserve(size int) {
	size = min(size, 1000)
	c.names = make(map[string]int, size)
	c.ids = make(map[[32]byte]int, size)
	if c.sub.Format != "Xray JSON" {
		c.labels = make(map[alias]bool, size)
	}
	c.sub.Nodes = make([]Node, 0, size)
	c.sub.Profiles = make([]Profile, 0, size)
}

func (c *catalog) add(title string, nodes []Node) error {
	if err := refusalText(title); err != nil {
		return err
	}
	label := Label(title)
	var p Profile
	seen := map[int]bool{}
	for _, n := range nodes {
		if !n.normalize() {
			c.sub.Skipped++
			continue
		}
		n.Name = ""
		encoded, _ := json.Marshal(n)
		key := sha256.Sum256(encoded)
		idx, exists := c.ids[key]
		if !exists {
			idx = len(c.sub.Nodes)
			if idx >= 1000 {
				return ErrLimit
			}
			n.Name = fmt.Sprintf("vless-%x", key[:8])
			if n.GRPC != nil && n.GRPC.Binding != "" {
				if c.sub.GRPCBindings == nil {
					c.sub.GRPCBindings = make(map[string]string)
				}
				c.sub.GRPCBindings[n.Name] = n.GRPC.Binding
			}
			c.sub.Nodes = append(c.sub.Nodes, n)
			c.ids[key] = idx
		}
		// Keep different named profiles for the same endpoint, but probe it once.
		if c.sub.Format != "Xray JSON" {
			k := alias{idx, label}
			if c.labels[k] {
				c.sub.Duplicates++
				continue
			}
			c.labels[k] = true
		}
		if seen[idx] {
			c.sub.Duplicates++
			continue
		}
		if len(p.Members) == 0 {
			p.Network = n.Network
			p.Security = n.Security()
		} else {
			if p.Network != n.Network {
				p.Network = "MIX"
			}
			if p.Security != n.Security() {
				p.Security = "MIX"
			}
		}
		p.Members = append(p.Members, idx)
		if len(nodes) > 1 {
			seen[idx] = true
		}
	}
	if len(p.Members) == 0 {
		return nil
	}
	if len(c.sub.Profiles) >= 1000 {
		return ErrLimit
	}
	code, name := country(label)
	if name == "" {
		name = fmt.Sprintf("Профиль %d", len(c.sub.Profiles)+1)
	}
	p.ID, p.Country = ID(), code
	base := name
	for c.names[name] != 0 {
		c.names[base]++
		name = fmt.Sprintf("%s · %d", base, c.names[base])
	}
	c.names[name] = 1
	p.Name = name
	c.sub.Profiles = append(c.sub.Profiles, p)
	return nil
}

func parseURI(line string) (Node, string) {
	u, err := url.Parse(line)
	if err != nil || u.Scheme != "vless" || u.User == nil {
		return Node{}, ""
	}
	// URL.Query silently drops malformed pairs, potentially turning TLS
	// into a plain connection or a WebSocket path into the default path.
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Node{}, u.Fragment
	}
	// Exporters vary in key casing and spelling. Merge aliases before
	// checking for conflicting parameters, preserving case-sensitive values.
	for key, vals := range q {
		field := strings.ToLower(key)
		switch field {
		case "servername":
			field = "sni"
		case "fingerprint":
			field = "fp"
		case "publickey":
			field = "pbk"
		case "shortid":
			field = "sid"
		case "network", "transport":
			field = "type"
		case "security", "type", "encryption", "headertype", "sni", "fp", "flow", "pbk", "sid", "alpn", "path", "host", "servicename":
		default:
			continue
		}
		if key != field {
			q[field] = append(q[field], vals...)
			delete(q, key)
		}
		for _, v := range q[field][1:] {
			if v != q[field][0] {
				return Node{}, u.Fragment
			}
		}
	}
	if header := q.Get("headertype"); header != "" && !strings.EqualFold(header, "none") {
		return Node{}, u.Fragment
	}
	if q.Get("encryption") != "" && !strings.EqualFold(q.Get("encryption"), "none") {
		return Node{}, u.Fragment
	}
	port, _ := strconv.Atoi(u.Port())
	n := Node{Type: "vless", Host: u.Hostname(), Port: port, UUID: u.User.Username(), Network: strings.ToLower(q.Get("type")), UDP: true, SNI: q.Get("sni"), Fingerprint: q.Get("fp"), Flow: q.Get("flow")}
	security := strings.ToLower(q.Get("security"))
	if security != "reality" && (q.Get("pbk") != "" || q.Get("sid") != "") {
		return Node{}, u.Fragment
	}
	switch security {
	case "tls":
		n.TLS = true
	case "reality":
		n.Reality = &Reality{q.Get("pbk"), q.Get("sid")}
	case "", "none":
	default:
		return Node{}, u.Fragment
	}
	if v := q.Get("alpn"); v != "" {
		n.ALPN = strings.Split(v, ",")
		for i, protocol := range n.ALPN {
			n.ALPN[i] = strings.TrimSpace(protocol)
			if n.ALPN[i] == "" {
				return Node{}, u.Fragment
			}
		}
	}
	if n.Network == "ws" {
		n.WS = &WS{q.Get("path"), map[string]string{"Host": q.Get("host")}}
	}
	if n.Network == "grpc" {
		n.GRPC = &GRPC{Service: q.Get("servicename")}
	}
	return n, u.Fragment
}

func Parse(raw []byte) (Subscription, error) {
	var zero Subscription
	if len(raw) > MaxBody {
		return zero, ErrLimit
	}
	raw = trimPayload(raw)
	if len(raw) > 0 && raw[0] == '<' {
		return zero, ErrHTML
	}
	if len(raw) == 0 {
		return zero, ErrFormat
	}
	if len(raw) < 1024 && !bytes.Contains(raw, []byte("://")) {
		if err := refusalText(string(raw)); err != nil {
			return zero, err
		}
	}
	var c catalog
	if raw[0] != '[' && raw[0] != '{' && !bytes.ContainsRune(raw, ':') {
		b, e := decodeBytes(raw)
		if e != nil {
			return zero, ErrFormat
		}
		raw = trimPayload(b)
		c.sub.Format = "Base64"
	}
	if len(raw) == 0 || !utf8.Valid(raw) {
		return zero, ErrFormat
	}
	if raw[0] == '<' {
		return zero, ErrHTML
	}
	if len(raw) < 1024 && !bytes.Contains(raw, []byte("://")) {
		if err := refusalText(string(raw)); err != nil {
			return zero, err
		}
	}
	switch {
	case raw[0] == '[' && bytes.HasPrefix(bytes.TrimSpace(raw[1:]), []byte{'"'}):
		c.sub.Format = "VLESS JSON"
		c.reserve(bytes.Count(raw, []byte("://")))
		if err := c.parseLinks(raw); err != nil {
			return zero, err
		}
	case raw[0] == '[' || raw[0] == '{' && !mihomoObject(raw):
		c.sub.Format = "Xray JSON"
		c.reserve(bytes.Count(raw, []byte(`"outbounds"`)))
		if err := c.parseJSON(raw); err != nil {
			return zero, err
		}
	case raw[0] == '{' || looksLikeYAML(raw):
		c.sub.Format = "Mihomo YAML"
		if err := c.parseMihomo(raw); err != nil {
			return zero, err
		}
	default:
		if c.sub.Format == "" {
			c.sub.Format = "VLESS"
		}
		c.reserve(bytes.Count(raw, []byte("://")))
		for len(raw) > 0 {
			line, rest, _ := bytes.Cut(raw, []byte{'\n'})
			raw = rest
			if len(line) > 16384 {
				c.sub.Skipped++
				continue
			}
			text := strings.TrimSpace(string(line))
			if text == "" || strings.HasPrefix(text, "#") {
				continue
			}
			if err := c.addLink(text); err != nil {
				return zero, err
			}
		}
	}
	if len(c.sub.Profiles) == 0 {
		return zero, ErrFormat
	}
	return c.sub, nil
}

func (c *catalog) addLink(text string) error {
	if len(text) > 16384 {
		c.sub.Skipped++
		return nil
	}
	if len(text) < 8 || !strings.EqualFold(text[:8], "vless://") {
		c.sub.Skipped++
		return refusalText(text)
	}
	n, label := parseURI(text)
	return c.add(label, []Node{n})
}
