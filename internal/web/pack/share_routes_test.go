package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"beam2pk/internal/routing"
)

func TestWireGuardClientExport(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deployment", "keenetic", "data", "ru-lan.txt")
	b, err := clientRouteData(path)
	if err != nil {
		t.Fatal(err)
	}
	artifact, e := os.ReadFile("../share_routes.json")
	if e != nil || !bytes.Equal(bytes.TrimSpace(artifact), b) {
		t.Fatal("stale client export, run go generate ./internal/web")
	}
	var plan clientRoutePlan
	if json.Unmarshal(b, &plan) != nil || len(b) > 8192 || len(plan.Domains) != 48 ||
		strings.Join(plan.Zones, " ") != "ru xn--p1ai su" || plan.Total != 13129 || plan.Networks != 64 {
		t.Fatal("unexpected route plan budget or source")
	}
	domain := regexp.MustCompile(`^[a-z0-9][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$`)
	names := make(map[string]bool)
	for _, s := range plan.Domains {
		if !domain.MatchString(s) || names[s] {
			t.Fatalf("unsafe or duplicate domain %q", s)
		}
		names[s] = true
	}
	for _, s := range []string{"ya.ru", "vk.com", "gosuslugi.ru", "yastatic.net", "sberbank.ru"} {
		if !names[s] {
			t.Fatalf("missing %s", s)
		}
	}
	full, e := routing.ReadRegionalPrefixes(path)
	if e != nil || plan.Total != len(full) {
		t.Fatal("bad source count")
	}
	valid := make(map[string]bool)
	for _, s := range full {
		valid[s] = true
	}
	lines := strings.Split(plan.BAT, "\r\n")
	if len(lines) != plan.Networks+1 || lines[plan.Networks] != "" || plan.Networks > 1024 {
		t.Fatal("invalid import size or line endings")
	}
	var prefixes []netip.Prefix
	syntax := regexp.MustCompile(`^route ADD ([0-9.]+) MASK ([0-9.]+) 0\.0\.0\.0$`)
	for _, line := range lines[:plan.Networks] {
		parts := syntax.FindStringSubmatch(line)
		if len(parts) != 3 {
			t.Fatalf("unexpected command %q", line)
		}
		ip, err := netip.ParseAddr(parts[1])
		bits, size := net.IPMask(net.ParseIP(parts[2]).To4()).Size()
		if err != nil || !ip.Is4() || size != 32 || bits < 8 {
			t.Fatalf("bad network or mask in %q", line)
		}
		p := netip.PrefixFrom(ip, bits)
		if !valid[p.String()] || p.Masked() != p {
			t.Fatalf("not an exact member of the RU list: %s", p)
		}
		for _, other := range prefixes {
			if p.Overlaps(other) {
				t.Fatal("duplicate/overlapping ranges")
			}
		}
		prefixes = append(prefixes, p)
	}
	for addr, wantWAN := range map[string]bool{
		"77.88.55.55": true, "87.240.132.72": true, "217.69.139.200": true,
		"1.1.1.1": false, "8.8.8.8": false, "10.214.84.1": false, "192.168.10.1": false, "127.0.0.1": false,
	} {
		found := false
		for _, p := range prefixes {
			found = found || p.Contains(netip.MustParseAddr(addr))
		}
		if found != wantWAN {
			t.Errorf("unexpected WAN selection for %s", addr)
		}
	}
}

func TestWireGuardClientRejectsInvalidSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ru-lan.txt")
	if data, err := clientRouteData(path); err == nil || data != nil {
		t.Fatal("accepted missing region list")
	}
	if err := os.WriteFile(path, []byte("0.0.0.0/0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := clientRouteData(path); err == nil || data != nil {
		t.Fatal("accepted altered source")
	}
}
