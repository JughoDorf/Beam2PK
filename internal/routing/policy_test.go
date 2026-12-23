package routing

import (
	"os"
	"path/filepath"
	"slices"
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
