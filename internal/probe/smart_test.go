package probe

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestSmartEachServiceAcrossEngines(t *testing.T) {
	catalog := SmartCatalog()
	if len(catalog) != 25 {
		t.Fatal("unexpected number of services", len(catalog))
	}
	var ids []string
	for id, domains := range catalog {
		ids = append(ids, id)
		t.Run(id, func(t *testing.T) {
			o := RouteOptions{Mode: "smart", Presets: []string{id}, CheckSelection: true}
			kit, err := o.SmartKit("203.0.113.8")
			if err != nil || len(domains) == 0 || len(kit.Domains) != len(domains) {
				t.Fatal(kit, err)
			}
			for _, name := range domains {
				if !routeDomain(name) || !slices.Contains(kit.Domains, name) {
					t.Fatal("bad or missing domain", name)
				}
				if id != "google" && (name == "google.com" || name == "googleapis.com") || name == "akamaized.net" {
					t.Fatal("overbroad suffix", name)
				}
			}
			for _, tun := range []bool{true, false} {
				r := Runner{Gateway: true, phoneTUN: tun, scopedTProxy: !tun, target: endpoint, alternate: secondEndpoint, Routing: o}
				cfg := object{}
				if err := r.mihomoPolicy(cfg); err != nil {
					t.Fatal(err)
				}
				m := cfg["rules"].([]string)
				p := nativePlan{outs: []object{{"tag": "pin", "protocol": "vless"}}}
				x, err := r.sessionPolicy(&p, "pin")
				if err != nil || m[len(m)-1] != "MATCH,DIRECT" || x.rules[len(x.rules)-1]["outboundTag"] != "local" {
					t.Fatal("wrong default route", tun, err)
				}
				var via []string
				for _, rule := range x.rules {
					if rule["outboundTag"] == "pin" {
						via = rule["domain"].([]string)
					}
				}
				for _, d := range domains {
					if !slices.Contains(m, "DOMAIN-SUFFIX,"+d+",AUTO_OUT") || !slices.Contains(via, "domain:"+d) {
						t.Fatal("missing service rule", tun, d)
					}
				}
			}
			o.Direct = []string{"sub." + domains[0]}
			if o.Validate() == nil {
				t.Fatal("conflicting direct rule accepted")
			}
		})
	}
	if err := (RouteOptions{Mode: "smart", Presets: ids}).Validate(); err != nil {
		t.Fatal("combined choices", err)
	}
}

func TestSmartCatalogue(t *testing.T) {
	o := RouteOptions{Mode: "smart", Presets: []string{"youtube", "steam"}, VPN: []string{"93.184.216.34", "api.example.org", "93.184.216.34/32"}}
	k, e := o.SmartKit("8.8.8.8")
	if e != nil || len(k.Prefixes) != 1 || slices.Contains(k.Domains, "google.com") || !slices.Contains(k.Domains, "googlevideo.com") || !slices.Contains(k.Domains, "steampowered.com") {
		t.Fatal(k, e)
	}
	o.Presets = []string{"steam", "youtube"}
	second, e := o.SmartKit("8.8.8.8")
	if e != nil || second.Revision != k.Revision {
		t.Fatal("unstable manifest")
	}
	o.Presets = []string{"steam"}
	third, e := o.SmartKit("8.8.8.8")
	if e != nil || third.Revision == k.Revision {
		t.Fatal("list change hidden")
	}
	for _, endpoint := range []string{"93.184.216.34", "host.example", "::1", "127.0.0.1"} {
		if _, err := o.SmartKit(endpoint); err == nil {
			t.Fatal("loop", endpoint)
		}
	}
	for _, invalid := range []RouteOptions{
		{Mode: "smart"}, {Mode: "smart", Presets: []string{"unknown"}},
		{Mode: "smart", VPN: []string{"10.1.1.1"}}, {Mode: "smart", VPN: []string{"printer.lan"}},
		{Mode: "smart", VPN: []string{"0.0.0.0/0"}}, {Mode: "smart", VPN: []string{"172.0.0.0/8"}},
		{Mode: "smart", Presets: []string{"youtube"}, Direct: []string{"a.googlevideo.com"}},
		{Mode: "smart", VPN: []string{"8.8.8.0/24"}, Direct: []string{"8.8.8.1"}},
	} {
		if invalid.Validate() == nil {
			t.Fatal("accepted conflict", invalid)
		}
	}
}

func TestSmartXrayBlockPriority(t *testing.T) {
	r := Runner{Gateway: true, phoneTUN: true, Routing: RouteOptions{Mode: "smart", SmartPeer: true, Presets: []string{"youtube"}}}
	blocks, e := r.smartBlocks(t.Context(), []byte(`{"outbounds":[{"tag":"drop","protocol":"blackhole"}],"routing":{"rules":[{"domain":["domain:blocked.youtube.com"],"outboundTag":"drop"}]}}`))
	if e != nil || len(blocks) != 1 {
		t.Fatal(e)
	}
	p := nativePlan{smartDeny: blocks, outs: []object{{"tag": "pin", "protocol": "vless"}}}
	policy, e := r.sessionPolicy(&p, "pin")
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(policy.rules)
	text := string(raw)
	i, j, k := strings.Index(text, "blocked.youtube.com"), strings.Index(text, SmartSource), strings.Index(text, "domain:youtube.com")
	if i < 0 || j <= i || k <= j || policy.rules[len(policy.rules)-1]["outboundTag"] != "local" {
		t.Fatal(text)
	}
	if _, e := r.smartBlocks(t.Context(), []byte(`{"outbounds":[{"tag":"drop","protocol":"blackhole"}],"routing":{"rules":[{"unsupported":"v","outboundTag":"drop"}]}}`)); e == nil {
		t.Fatal("deny lost")
	}
}

func TestSmartQUICCIDR(t *testing.T) {
	r := Runner{Gateway: true, phoneTUN: true, target: endpoint, alternate: secondEndpoint, Routing: RouteOptions{Mode: "smart", CheckSelection: true, SmartPeer: true, VPN: []string{"8.8.8.8"}}}
	cfg := object{}
	if err := r.mihomoPolicy(cfg); err != nil {
		t.Fatal(err)
	}
	r.quicMihomo(cfg)
	rules := cfg["rules"].([]string)
	if !slices.Contains(rules, "AND,((NETWORK,UDP),(DST-PORT,443),(IP-CIDR,8.8.8.8/32,no-resolve)),REJECT") || !slices.Contains(rules, "SRC-IP-CIDR,"+SmartSource+",selected-vless") || rules[len(rules)-1] != "MATCH,DIRECT" {
		t.Fatal(rules)
	}
}
func TestEgressLiteralOnly(t *testing.T) {
	for _, ip := range []string{"::1", "192.168.100.8", "127.0.0.1", "100.64.9.1", "203.0.113.7", "<html>", "8.8.8.8 extra", "8.8.8.8" + strings.Repeat(" ", 80)} {
		if parseEgress(strings.NewReader(ip)) != "" {
			t.Fatal("invalid external IP accepted")
		}
	}
	if parseEgress(strings.NewReader("8.8.8.8\n")) != "8.8.8.8" {
		t.Fatal("external IPv4")
	}
}
