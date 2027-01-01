package probe

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"beam2pk/internal/routing"
)

func TestNewSelectionConflicts(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  RouteOptions
		row  string
	}{
		{"parent domain", RouteOptions{Mode: "custom", VPN: []string{"Example.ORG."}, Direct: []string{"198.51.100.4", "files.example.org"}}, "строка 2"},
		{"covered address", RouteOptions{Mode: "custom", VPN: []string{"203.0.113.0/24"}, Direct: []string{"203.0.113.4"}}, "строка 1"},
		{"covered CIDR", RouteOptions{Mode: "custom", VPN: []string{"203.0.113.0/24"}, Direct: []string{"203.0.113.0/25"}}, "строка 1"},
		{"covered by union", RouteOptions{Mode: "custom", VPN: []string{"203.0.113.128/25", "203.0.113.0/25"}, Direct: []string{"203.0.113.0/24"}}, "строка 1"},
		{"last address", RouteOptions{Mode: "custom", VPN: []string{"0.0.0.0/0"}, Direct: []string{"255.255.255.255"}}, "строка 1"},
		{"category suffix", RouteOptions{Mode: "services", VPN: []string{"work.example", "WORK.example", "mAps.YANDEX.com."}}, "строка 3"},
		{"category exact", RouteOptions{Mode: "services", VPN: []string{"kp-config-smart-tv.akamaized.net"}}, "строка 1"},
		{"category name", RouteOptions{Mode: "services", VPN: []string{"2gis.com"}}, "строка 1"},
		{"LAN", RouteOptions{Mode: "services", VPN: []string{"work.example", "192.168.10.1"}}, "строка 2"},
		{"carrier NAT", RouteOptions{Mode: "services", VPN: []string{"100.95.0.0/16"}}, "строка 1"},
		{"loopback", RouteOptions{Mode: "services", VPN: []string{"127.0.0.1"}}, "строка 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.opt
			if err := o.Validate(); err != nil {
				t.Fatalf("saved choices must remain readable, got %v", err)
			}
			before, _ := json.Marshal(o)
			err := o.ValidateSelection()
			if err == nil || !strings.Contains(err.Error(), tc.row) {
				t.Fatalf("expected %q, got %v", tc.row, err)
			}
			for _, raw := range append(append([]string{}, o.VPN...), o.Direct...) {
				if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(raw)) {
					t.Fatal("user input in error")
				}
			}
			after, _ := json.Marshal(o)
			if string(after) != string(before) {
				t.Fatal("selection changed")
			}
		})
	}
}

func TestSelectionDoesNotExpandDirectRules(t *testing.T) {
	for _, o := range []RouteOptions{
		{Mode: "services", VPN: []string{"notyandex.com", "child.kp-config-smart-tv.akamaized.net", "example.akamaihd.net", "192.168.0.0/15", "198.51.100.3"}},
		{Mode: "custom", VPN: []string{"files.example.org", "203.0.113.8"}, Direct: []string{"example.org", "203.0.113.0/24"}},
		{Mode: "custom", VPN: []string{"example.org", "203.0.113.0/25", "203.0.113.192/26"}, Direct: []string{"notexample.org", "203.0.113.0/24"}},
		{Mode: "custom", VPN: []string{"yandex.com", "2gis.com"}, Direct: []string{"work.example"}},
		{Mode: "services", Presets: []string{"chatgpt"}},
		{Mode: "ru", Direct: []string{"2gis.com"}},
		{Mode: "provider"},
	} {
		if err := o.ValidateSelection(); err != nil {
			t.Fatal(o, err)
		}
	}
	for _, s := range []string{"test.ru", "shop.steampowered.com", "host.local", "home.arpa", "work.lan"} {
		err := (RouteOptions{Mode: "services", VPN: []string{"work.example", s}}).ValidateSelection()
		if err == nil || !strings.Contains(err.Error(), "строка 2") {
			t.Fatal("missing row for reserved domain", err)
		}
	}
	o := RouteOptions{Mode: "services", VPN: []string{"https://example.invalid/private-secret"}}
	if err := o.ValidateSelection(); err == nil || strings.Contains(err.Error(), "private-secret") {
		t.Fatal("invalid input exposed", err)
	}
}

func TestSelectionAgainstLoadedRU(t *testing.T) {
	ips := []string{"203.0.113.0/24", "198.51.100.0/25"}
	o := RouteOptions{Mode: "services", VPN: []string{"work.example", "198.51.100.0/28", "203.0.113.3"}}
	if err := o.ValidateRegionalSelection(ips); err == nil || !strings.Contains(err.Error(), "строка 2") || strings.Contains(err.Error(), "198.51.100.") {
		t.Fatal(err)
	}
	if err := o.ValidateRegionalSelection([]string{"geoip:ru"}); err != nil {
		t.Fatal("unsupported data fallback", err)
	}
	o.VPN = []string{"198.51.100.0/24", "192.0.2.1", "work.example"}
	if err := o.ValidateRegionalSelection(ips); err != nil {
		t.Fatal("partial overlap", err)
	}
	o.Mode = "custom"
	o.VPN = []string{"203.0.113.8"}
	if err := o.ValidateRegionalSelection(ips); err != nil {
		t.Fatal("non-managed routing", err)
	}
}

func TestSelectionActualExport(t *testing.T) {
	ips, err := routing.ReadRegionalPrefixes(filepath.Join("..", "..", "deployment", "keenetic", "data", "ru-lan.txt"))
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("optional RU export unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	o := RouteOptions{Mode: "services", VPN: []string{"unrelated.example", ips[0]}}
	if err := o.ValidateRegionalSelection(ips); err == nil || !strings.Contains(err.Error(), "строка 2") {
		t.Fatal(err)
	}
}

func TestRegionalPrefixUnion(t *testing.T) {
	o := RouteOptions{Mode: "services", VPN: []string{"work.example", "203.0.113.0/24", "192.0.2.7"}}
	for _, ips := range [][]string{
		{"192.0.2.0/24", "203.0.113.0/25", "203.0.113.128/26", "203.0.113.192/26"},
		{"203.0.113.128/26", "192.0.2.0/24", "203.0.113.192/26", "203.0.113.0/25"},
		{"203.0.113.0/26", "203.0.113.0/25", "203.0.113.128/25"},
	} {
		err := o.ValidateRegionalSelection(ips)
		var issue *RouteIssue
		if !errors.As(err, &issue) || issue.Row != 2 || issue.List != "vpn" {
			t.Fatalf("missed earliest conflict in %v: %v", ips, err)
		}
	}
	for _, ips := range [][]string{
		{"203.0.113.0/25", "203.0.113.0/25", "203.0.113.192/26"},
		{"203.0.113.128/26", "203.0.113.0/25", "203.0.113.224/27"},
	} {
		if err := o.ValidateRegionalSelection(ips); err != nil {
			t.Fatal("gap reported as fully covered", err)
		}
	}
}

func BenchmarkRegionalSelection(b *testing.B) {
	ips, err := routing.ReadRegionalPrefixes(filepath.Join("..", "..", "deployment", "keenetic", "data", "ru-lan.txt"))
	if errors.Is(err, os.ErrNotExist) {
		b.Skip("optional RU export unavailable")
	}
	if err != nil {
		b.Fatal(err)
	}
	o := RouteOptions{Mode: "services", VPN: []string{"203.0.113.1", "198.51.100.0/24"}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := o.ValidateRegionalSelection(ips); err != nil {
			b.Fatal(err)
		}
	}
}
