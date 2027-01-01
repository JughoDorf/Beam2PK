package routing

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	cfg := map[string]any{}
	if err := Configure(cfg, "https://probe.ru/test", "https://127.0.0.1:123/"); err != nil {
		t.Fatal(err)
	}
	rules := cfg["rules"].([]string)
	if rules[0] != "DOMAIN,probe.ru,selected-vless" || rules[1] != "IP-CIDR,127.0.0.1/32,selected-vless,no-resolve" || rules[len(rules)-1] != "MATCH,selected-vless" {
		t.Fatal(rules)
	}
	for _, rule := range []string{"DOMAIN-SUFFIX,ru,DIRECT", "DOMAIN-SUFFIX,xn--p1ai,DIRECT", "DOMAIN-SUFFIX,su,DIRECT", "RULE-SET,ru-sites,DIRECT", "RULE-SET,ru-ips,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"} {
		if !slices.Contains(rules, rule) {
			t.Fatal(rule)
		}
	}
	if Configure(cfg, "") != ErrRules {
		t.Fatal("missing probe target")
	}
	if !slices.Contains(rules, "DOMAIN-SUFFIX,steamcontent.com,DIRECT") ||
		!slices.Contains(rules, "DOMAIN,steamcdn-a.akamaihd.net,DIRECT") ||
		slices.Contains(rules, "DOMAIN-SUFFIX,akamaihd.net,DIRECT") {
		t.Fatal("Steam bypass must not include unrelated CDN names")
	}
}
func TestRejectInvalidFiles(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if Stage(src, dst) != ErrRules {
		t.Fatal("accepted missing rules")
	}
	if err := os.WriteFile(filepath.Join(src, "ru.mrs"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if Stage(src, dst) != ErrRules {
		t.Fatal("accepted corrupt rules")
	}
	if files, err := os.ReadDir(dst); err != nil || len(files) != 0 {
		t.Fatal("unchecked file staged")
	}
}

func TestRegionalDomainEncoding(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(ruSites, "\r\n", "\n")), "\n")
	want := []string{"domain:ru", "domain:xn--p1ai", "domain:su"}
	for _, line := range lines {
		if name, ok := strings.CutPrefix(line, "+."); ok {
			want = append(want, "domain:"+name)
		} else {
			want = append(want, "full:"+line)
		}
	}
	for i := 0; i < 2; i++ {
		got, err := RegionalDomains()
		if err != nil || !slices.Equal(got, want) {
			t.Fatal("embedded domain list changed", err)
		}
		// Appending custom routes and changing the result of one launch
		// must not affect any subsequent session.
		got = append(got, SteamDomains()...)
		got[3] = "domain:local.example"
	}
}

func BenchmarkRegionalDomains(b *testing.B) {
	for i := 0; i < b.N; i++ {
		domains, err := RegionalDomains()
		if err != nil || len(domains) == 0 {
			b.Fatal(err)
		}
		_ = append(domains, SteamDomains()...)
	}
}
