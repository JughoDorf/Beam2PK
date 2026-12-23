package subs

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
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
	if utf8.RuneCountInString(s) > 90 {
		s = string([]rune(s)[:90])
	}
	return s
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
	// Normal Base64 decodes directly. Only allocate a normalization buffer for
	// whitespace or the URL-safe alphabet. The caller's input stays intact.
	if bytes.ContainsAny(src, "-_ \t\n\r\v\f") || !utf8.Valid(src) || bytes.IndexFunc(src, unicode.IsSpace) >= 0 {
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
	}
	src = bytes.TrimRight(src, "=")
	b := make([]byte, base64.RawStdEncoding.DecodedLen(len(src)))
	n, err := base64.RawStdEncoding.Decode(b, src)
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
			host := n.WS.Headers["Host"]
			n.WS.Headers = nil
			if host != "" {
				n.WS.Headers = map[string]string{"Host": host}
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

func (c *catalog) add(title string, nodes []Node) error {
	if err := refusalText(title); err != nil {
		return err
	}
	code, name := country(Label(title))
	if name == "" {
		name = fmt.Sprintf("Профиль %d", len(c.sub.Profiles)+1)
	}
	p := Profile{ID: ID(), Country: code, Name: name}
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
			c.sub.Nodes = append(c.sub.Nodes, n)
			c.ids[key] = idx
		}
		// Keep different named profiles for the same endpoint, but probe it once.
		if c.sub.Format != "Xray JSON" {
			k := alias{idx, Label(title)}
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
		if !seen[idx] {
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
			seen[idx] = true
		}
	}
	if len(p.Members) == 0 {
		return nil
	}
	if len(c.sub.Profiles) >= 1000 {
		return ErrLimit
	}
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
	q := u.Query()
	if q.Get("encryption") != "" && q.Get("encryption") != "none" {
		return Node{}, u.Fragment
	}
	port, _ := strconv.Atoi(u.Port())
	n := Node{Type: "vless", Host: u.Hostname(), Port: port, UUID: u.User.Username(), Network: q.Get("type"), UDP: true, SNI: q.Get("sni"), Fingerprint: q.Get("fp"), Flow: q.Get("flow")}
	switch q.Get("security") {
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
	}
	if n.Network == "ws" {
		n.WS = &WS{q.Get("path"), map[string]string{"Host": q.Get("host")}}
	}
	if n.Network == "grpc" {
		n.GRPC = &GRPC{q.Get("serviceName")}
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
	c := catalog{labels: map[alias]bool{}, ids: map[[32]byte]int{}, names: map[string]int{}}
	if !bytes.ContainsRune(raw, ':') {
		b, e := decodeBytes(raw)
		if e != nil || !utf8.Valid(b) {
			return zero, ErrFormat
		}
		raw = trimPayload(b)
		c.sub.Format = "Base64"
	}
	if len(raw) == 0 || !utf8.Valid(raw) || raw[0] == '<' {
		return zero, ErrFormat
	}
	if len(raw) < 1024 && !bytes.Contains(raw, []byte("://")) {
		if err := refusalText(string(raw)); err != nil {
			return zero, err
		}
	}
	switch {
	case raw[0] == '[' || raw[0] == '{' && !bytes.Contains(raw, []byte(`"proxies"`)):
		c.sub.Format = "Xray JSON"
		if err := c.parseJSON(raw); err != nil {
			return zero, err
		}
	case bytes.HasPrefix(raw, []byte("proxies:")) || bytes.Contains(raw, []byte("\nproxies:")) || raw[0] == '{':
		c.sub.Format = "Mihomo YAML"
		var input struct {
			Proxies []Node `yaml:"proxies"`
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&input); err != nil || dec.Decode(&struct{}{}) != io.EOF {
			return zero, ErrFormat
		}
		for _, n := range input.Proxies {
			if err := c.add(n.Name, []Node{n}); err != nil {
				return zero, err
			}
		}
	default:
		if c.sub.Format == "" {
			c.sub.Format = "VLESS"
		}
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
			n, label := parseURI(text)
			if err := c.add(label, []Node{n}); err != nil {
				return zero, err
			}
		}
	}
	if len(c.sub.Profiles) == 0 {
		return zero, ErrFormat
	}
	c.sub.Selected = c.sub.Profiles[0].ID
	return c.sub, nil
}

// UnmarshalYAML starts with UDP enabled but respects an explicit false.
func (n *Node) UnmarshalYAML(v *yaml.Node) error {
	type plain Node
	n.UDP = true
	return v.Decode((*plain)(n))
}
