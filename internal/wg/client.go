// Package wg issues IPv4 WireGuard profiles for a device or a router using
// source NAT. The native router interface owns the server's private key.
package wg

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// Special-use ranges not already excluded by IsGlobalUnicast and IsPrivate.
// https://www.iana.org/assignments/iana-ipv4-special-registry/
var special = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// ValidEndpoint accepts a public IPv4 literal or an ASCII DNS hostname. It
// checks syntax only for hostnames; the importing client resolves them.
func ValidEndpoint(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return false
		}
		for _, prefix := range special {
			if prefix.Contains(ip) {
				return false
			}
		}
		return true
	}
	// No search-domain expansion or ambiguous numeric host literals.
	dot := strings.LastIndexByte(host, '.')
	if dot <= 0 || dot+1 == len(host) || !letter(host[dot+1]) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if !letter(b) && (b < '0' || b > '9') && b != '-' {
				return false
			}
		}
	}
	tld := host[dot+1:]
	return !strings.EqualFold(tld, "localhost") && !strings.EqualFold(tld, "local")
}

func letter(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// ValidPublic checks the canonical padded encoding of a WireGuard public key.
// Issue additionally verifies that X25519 accepts the peer for key agreement.
func ValidPublic(s string) bool {
	return parsePublic(s) != nil
}

func parsePublic(s string) *ecdh.PublicKey {
	if len(s) != base64.StdEncoding.EncodedLen(32) {
		return nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != 32 || raw[31]&0x80 != 0 || [32]byte(raw) == [32]byte{} {
		return nil
	}
	peer, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil
	}
	return peer
}

// Issue returns the public key for the server and a one-time client config.
// The caller should clear(config) after delivering it to the client.
func Issue(serverPublic, endpoint string, port uint16, address, dns netip.Addr) (clientPublic string, config []byte, err error) {
	if !ValidEndpoint(endpoint) || port == 0 {
		return "", nil, errors.New("Укажите общедоступный IPv4 или DNS-имя и UDP-порт WireGuard.")
	}
	if !address.Is4() || !address.IsPrivate() || !dns.Is4() || !dns.IsPrivate() || address == dns {
		return "", nil, errors.New("Для клиента и шлюза WireGuard нужны разные частные IPv4-адреса.")
	}
	badKey := errors.New("Некорректный открытый ключ сервера WireGuard.")
	peer := parsePublic(serverPublic)
	if peer == nil {
		return "", nil, badKey
	}
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, errors.New("Не удалось создать ключ клиента WireGuard.")
	}
	check, err := client.ECDH(peer)
	clear(check)
	if err != nil {
		return "", nil, badKey
	}

	// Write the canonical WireGuard scalar directly into the response
	// buffer. Avoid temporary strings containing the client private key.
	key := client.Bytes()
	defer clear(key)
	key[0] &= 248
	key[31] = key[31]&127 | 64
	clientPublic = base64.StdEncoding.EncodeToString(client.PublicKey().Bytes())
	config = make([]byte, 0, 320+len(endpoint))
	config = append(config, "[Interface]\nPrivateKey = "...)
	config = base64.StdEncoding.AppendEncode(config, key)
	config = append(config, "\nAddress = "...)
	config = address.AppendTo(config)
	config = append(config, "/32\nDNS = "...)
	config = dns.AppendTo(config)
	config = append(config, "\nMTU = 1320\n\n[Peer]\nPublicKey = "...)
	config = append(config, serverPublic...)
	config = append(config, "\nEndpoint = "...)
	config = append(config, endpoint...)
	config = append(config, ':')
	config = strconv.AppendUint(config, uint64(port), 10)
	config = append(config, "\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"...)
	return clientPublic, config, nil
}
