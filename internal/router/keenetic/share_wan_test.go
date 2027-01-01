package keenetic

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShareDefault(t *testing.T) {
	row := func(dev, cost string) string {
		return dev + " 00000000 00000000 0003 0 0 " + cost + " 00000000 0 0 0\n"
	}
	const head = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\nbr0 0001A8C0 00000000 0001 0 0 0 00FFFFFF 0 0 0\n"
	for _, c := range []struct {
		in, want string
		err      error
	}{
		{row("ppp0", "0"), "ppp0", nil},
		{row("eth2.2", "10") + row("ppp1", "12"), "eth2.2", nil},
		{row("usb0", "5") + row("eth1", "5") + row("wwan0", "1"), "wwan0", nil},
		{row("wan0", "0") + row("wan0", "0"), "wan0", nil},
		{row("ppp0", "10") + row("eth0", "10"), "", errMultiWAN},
		{row("br0", "1") + row("ppp0", "2"), "", errOtherWAN},
		{row("wg0", "0") + row("eth0", "3"), "", errOtherWAN},
		{row("eth0", "bad"), "", errNoWAN},
		{strings.Replace(row("wan0", "1"), "0003", "0201", 1), "", errNoWAN},
		{strings.Replace(row("wan0", "1"), "0003", "0000", 1), "", errNoWAN},
		{row("wan0", "1") + "bad\n", "", errNoWAN},
		{row("eth0", "0") + strings.Repeat("\n", 256<<10), "", errNoWAN},
		{"", "", errNoWAN},
	} {
		got, err := shareDefault(strings.NewReader(head + c.in))
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("got %q %v, expected %q %v", got, err, c.want, c.err)
		}
	}
	for _, name := range []string{"lo", "br0", "br1", "wg0", "b2wg0", "b2pktun0", "opkgtun0", "tap0", "tun0", "nwg0", "bmwg0", "eth+", "eth0:1", "eth0 -j ACCEPT", "-p", "../eth0", "eth0\n", "0123456789123456", "abcdefghijklmnop"} {
		if safeWANName(name) {
			t.Fatalf("unsafe name %q", name)
		}
	}
}

func TestShareLinkType(t *testing.T) {
	dir := t.TempDir()
	dev := filepath.Join(dir, "eth2.2")
	if os.Mkdir(dev, 0700) != nil {
		t.Fatal("mkdir")
	}
	for _, kind := range []string{"1", "512", "65534", "772"} {
		if e := os.WriteFile(filepath.Join(dev, "type"), []byte(kind+"\n"), 0600); e != nil {
			t.Fatal(e)
		}
		if shareLinkType(dir, "eth2.2") != (kind == "1" || kind == "512") {
			t.Fatal(kind)
		}
	}
	if e := os.WriteFile(filepath.Join(dev, "type"), []byte("1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, entry := range []string{"bridge", "master", "tun_flags", "brport"} {
		path := filepath.Join(dev, entry)
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
		if shareLinkType(dir, "eth2.2") {
			t.Fatal(entry)
		}
		if e := os.Remove(path); e != nil {
			t.Fatal(e)
		}
	}
}

func TestShareLookupAndAddress(t *testing.T) {
	if !lookupAgrees("192.0.2.8 via 10.0.0.1 dev eth2.2 src 10.0.0.2\n cache", "eth2.2") {
		t.Fatal("VLAN route")
	}
	for _, raw := range []string{"192.0.2.8 dev wg0", "local 192.0.2.8 dev eth2.2", "192.0.2.8 dev eth2.2 dev eth2.2", "192.0.2.8 dev eth2.20", ""} {
		if lookupAgrees(raw, "eth2.2") {
			t.Fatal(raw)
		}
	}
	for _, tc := range []struct {
		addrs  []string
		public string
		ok     bool
	}{
		{[]string{"10.0.0.2/24"}, "", true},
		{[]string{"100.64.1.2/24"}, "", true},
		{[]string{"169.254.1.1/16", "fe80::1/64"}, "", false},
		{[]string{"8.8.8.8/32"}, "8.8.8.8", true},
		{[]string{"8.8.8.8/32", "9.9.9.9/32"}, "", true},
	} {
		var addrs []net.Addr
		for _, addr := range tc.addrs {
			ip, prefix, e := net.ParseCIDR(addr)
			if e != nil {
				t.Fatal(e)
			}
			prefix.IP = ip
			addrs = append(addrs, prefix)
		}
		u, e := uplinkAddresses("wan0", addrs)
		if (e == nil) != tc.ok || u.public != tc.public {
			t.Fatal(tc, u, e)
		}
	}
}
