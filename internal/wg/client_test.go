package wg_test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"

	"beam2pk/internal/wg"
)

func TestEndpoint(t *testing.T) {
	maxLabel := strings.Repeat("a", 63)
	maxHost := strings.Repeat(maxLabel+".", 3) + strings.Repeat("b", 61)
	for _, host := range []string{
		"1.1.1.1", "100.128.0.1", "172.32.0.1", "vpn.example.org",
		"Gw-2.MyKeenetic.net", "8.site.xn--p1ai", maxHost,
	} {
		if !wg.ValidEndpoint(host) {
			t.Errorf("rejected hostname %q", host)
		}
	}
	for _, host := range []string{
		"", "0.0.0.0", "0.1.2.3", "10.1.2.3", "127.0.0.1", "169.254.1.2",
		"100.64.0.1", "100.127.255.255", "172.31.1.2", "192.168.1.1",
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "198.19.1.1",
		"224.0.0.1", "240.0.0.1", "255.255.255.255", "::1", "::ffff:1.1.1.1",
		"127.1", "0x7f.0x1", "0177.0.0.1", "123456789", "999.1.1.1",
		"localhost", "box.LocalHost", "box.local", "vpn..example", ".example",
		"vpn.example.", "-vpn.example", "vpn-.example", "host_name.example",
		maxHost + "x", maxLabel + "x.example", "тест.рф", " vpn.example",
		"https://vpn.example", "vpn.example:51820", "user@vpn.example",
		"vpn.example/path", "vpn.example#comment", "'vpn.example'", "\"vpn.example\"",
		"vpn.example\x00.org", "vpn.example\n[Peer]\nPublicKey = AAA",
		"vpn.example\r\nPostUp = something", "vpn.example;cmd",
	} {
		if wg.ValidEndpoint(host) {
			t.Errorf("accepted invalid hostname %q", host)
		}
	}
}

func publicFixture() string {
	// X25519 public base point. No server private key is needed.
	raw := [32]byte{9}
	return base64.StdEncoding.EncodeToString(raw[:])
}

func TestPublic(t *testing.T) {
	key := publicFixture()
	if !wg.ValidPublic(key) {
		t.Fatal("expected a valid public encoding")
	}
	for _, s := range []string{
		"", key[:43], key + "\n", key[:42] + "B=", key[:22] + "\r\n" + key[22:],
		key + "\nAllowedIPs = 0.0.0.0/0", strings.Repeat("A", 44),
		base64.StdEncoding.EncodeToString(make([]byte, 32)),
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32)),
	} {
		if wg.ValidPublic(s) {
			t.Error("accepted a malformed public key")
		}
	}
}

func TestIssue(t *testing.T) {
	address := netip.MustParseAddr("10.47.0.2")
	gateway := netip.MustParseAddr("10.47.0.1")
	server := publicFixture()
	var previous string
	for _, host := range []string{"vpn.example", "vpn.example", "1.1.1.1"} {
		pub, config, err := wg.Issue(server, host, 51820, address, gateway)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(config)
		if pub == previous || pub == server || !wg.ValidPublic(pub) {
			t.Fatal("invalid or reused client public key")
		}
		previous = pub
		lines := bytes.Split(config, []byte{'\n'})
		want := []string{
			"[Interface]", "", "Address = 10.47.0.2/32", "DNS = 10.47.0.1", "MTU = 1320",
			"", "[Peer]", "PublicKey = " + server, "Endpoint = " + host + ":51820",
			"AllowedIPs = 0.0.0.0/0", "PersistentKeepalive = 25", "",
		}
		if len(lines) != len(want) {
			t.Fatal("extra or missing lines in the INI profile")
		}
		for i, line := range want {
			if i != 1 && !bytes.Equal(lines[i], []byte(line)) {
				t.Fatalf("unexpected format at line %d", i+1)
			}
		}
		encoded, ok := bytes.CutPrefix(lines[1], []byte("PrivateKey = "))
		if !ok || len(encoded) != 44 {
			t.Fatal("malformed private key field")
		}
		var raw [33]byte
		n, err := base64.StdEncoding.Strict().Decode(raw[:], encoded)
		if err != nil || n != 32 || raw[0]&7 != 0 || raw[31]&192 != 64 {
			t.Fatal("not a WireGuard private key encoding")
		}
		client, err := ecdh.X25519().NewPrivateKey(raw[:n])
		clear(raw[:])
		if err != nil || base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()) != pub {
			t.Fatal("public key does not correspond to the private key in the profile")
		}
	}
}

func TestIssueRejectsInvalidInput(t *testing.T) {
	server := publicFixture()
	const host = "vpn.example"
	a := netip.MustParseAddr("10.47.0.2")
	g := netip.MustParseAddr("10.47.0.1")
	badPeer := [32]byte{1}
	for i, input := range []struct {
		key, endpoint string
		port          uint16
		address, dns  netip.Addr
	}{
		{server + "\n PostUp = cmd", host, 123, a, g},
		{base64.StdEncoding.EncodeToString(badPeer[:]), host, 123, a, g},
		{server, host + "\nMTU = 1", 123, a, g},
		{server, host, 0, a, g},
		{server, host, 123, a, a},
		{server, host, 123, netip.Addr{}, g},
		{server, host, 123, a, netip.MustParseAddr("fd00::1")},
		{server, host, 123, netip.MustParseAddr("1.1.1.1"), g},
	} {
		pub, config, err := wg.Issue(input.key, input.endpoint, input.port, input.address, input.dns)
		if err == nil || pub != "" || config != nil || strings.Contains(err.Error(), input.key) {
			t.Errorf("unexpected result for invalid input %d", i)
		}
	}
}
