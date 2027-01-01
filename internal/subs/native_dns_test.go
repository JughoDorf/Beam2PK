package subs

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestResolverPolicyRoundTrip(t *testing.T) {
	raw := []byte(`{"dns":{"hosts":{"full:DNS.example.invalid":["1.1.1.1","1.0.0.1"]},
	"disableFallbackIfMatch":true,"disableCache":true,"queryStrategy":"UseIP",
	"servers":[{"address":"https://dns.example.invalid/dns-query","queryStrategy":"UseIPv4",
	"skipFallback":true,"domains":["domain:example.org"],"expectIPs":["1.1.1.0/24"],
	"unexpectedIPs":["10.0.0.0/8"],"disableCache":false,"timeoutMs":1500},"9.9.9.9"]}}`)
	d, err := NativeDNS(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"queryStrategy":"UseIP"`, `"queryStrategy":"UseIPv4"`,
		`"skipFallback":true`, `"disableFallbackIfMatch":true`, `"disableCache":true`, `"disableCache":false`,
		`"expectedIPs":["1.1.1.0/24"]`, `"unexpectedIPs":["10.0.0.0/8"]`, `"timeoutMs":1500`,
		`"dns.example.invalid":["1.1.1.1","1.0.0.1"]`} {
		if !strings.Contains(string(encoded), field) {
			t.Fatal("dropped", field)
		}
	}
}

func TestDNSRefusesUnsafeSettingsWithoutLeakingValues(t *testing.T) {
	for _, raw := range []string{
		`{"servers":["1.1.1.1"],"hosts":{"geosite:private":"192.168.1.1"}}`,
		`{"servers":["1.1.1.1"],"hosts":{"geosite:file/other":"127.0.0.1"}}`,
		`{"servers":["1.1.1.1"],"hosts":{"geosite:!all":"127.0.0.1"}}`,
		`{"servers":["1.1.1.1"],"hosts":{"geosite:all":["127.0.0.1","8.8.8.8"]}}`,
		`{"servers":["1.1.1.1"],"hosts":{"geosite:all@":"127.0.0.2"}}`,
		`{"servers":["1.1.1.1"],"hosts":{"geosite:all":"#3"}}`,
		`{"servers":["1.1.1.1"],"hosts":{"secret.invalid":"127.0.0.1"}}`,
		`{"servers":["1.1.1.1"],"hosts":{"secret.invalid":"10.1.0.2"}}`,
		`{"servers":["1.1.1.1"],"hosts":{"secret.invalid":"localhost"}}`,
		`{"servers":["https://user:token@secret.invalid/dns-query"]}`,
		`{"servers":["https+local://secret.invalid/dns-query"]}`,
		`{"servers":["https://secret.invalid:8443/dns-query"]}`,
		`{"servers":["1.1.1.1"],"script":"secret.invalid"}`,
		`{"servers":["1.1.1.1"],"useSystemHosts":true}`,
		`{"servers":[{"address":"1.1.1.1","expectedIPs":["ext:secret.invalid:ru"]}]}`,
		`{"servers":[{"address":"1.1.1.1","domains":["ext:secret.invalid:ru"]}]}`,
		`{"servers":["https://never-resolve.invalid/dns-query","127.0.0.1"]}`,
	} {
		d, err := NativeDNS(t.Context(), []byte(`{"dns":`+raw+`}`))
		if d != nil || err == nil || errors.Is(err, ErrNetwork) {
			t.Fatalf("unsafe policy or premature lookup: %v", err)
		}
		hint := DNSHint(fmt.Errorf("secret.invalid: %w", err))
		if hint == "" || strings.Contains(hint, "secret.invalid") || strings.Contains(hint, "127.0.0.1") {
			t.Fatal("missing or unsafe DNS reason")
		}
	}
}
