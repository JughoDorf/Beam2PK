package probe

import (
	"context"
	"testing"
)

func TestTUNChecksAndDNS(t *testing.T) {
	key := "balance:main"
	p := nativePlan{rules: []object{{"type": "field", "network": "tcp,udp", "outboundTag": key}}, outs: []object{{"tag": "exit-0-"}, {"tag": "exit-1-"}}, load: map[string]object{key: {"type": "leastLoad"}}, selectors: map[string][]int{key: {0, 1}}, timings: map[int]int{0: 80, 1: 50}}
	trial := p
	trial.pinGroup(1)
	if len(p.selectors[key]) != 2 {
		t.Fatal("modified original group")
	}
	for _, dns := range []object{nil, {"servers": []string{"1.1.1.1"}}} {
		trial.dns = dns
		in := tunInbound()
		settings := in["settings"].(object)
		if len(settings) != 2 || settings["name"] != TUNName || settings["mtu"] != 1400 || in["protocol"] != "tun" || in["port"] != nil {
			t.Fatal(in)
		}
		cfg := trial.config([]object{in}, []object{{"type": "field", "inboundTag": []string{"local-client"}, "outboundTag": "exit-0-"}}, "exit-1-")
		if err := trial.balance(cfg, "exit-1-", 1); err != nil {
			t.Fatal(err)
		}
		addClientDNS(cfg, "phone-tun")
		rules := cfg["routing"].(object)["rules"].([]object)
		if dns != nil {
			if len(rules) != 3 || rules[2]["port"] != "53" || rules[2]["inboundTag"].([]string)[0] != "phone-tun" || rules[2]["outboundTag"] != "phone-dns" {
				t.Fatal(rules)
			}
			rules = rules[:2]
		}
		if len(rules) != 2 || rules[0]["outboundTag"] != "exit-1-" || rules[1]["outboundTag"] != "exit-1-" || cfg["burstObservatory"] != nil {
			t.Fatal(cfg)
		}
	}
}

func TestClientDNSRespectsExplicitPortPolicy(t *testing.T) {
	for _, in := range []object{tunInbound(), transparentXray(TrialPort, "provider")} {
		for _, action := range []string{"local", "deny", "exit-0-"} {
			p := nativePlan{
				dns:   object{"servers": []string{"1.1.1.1"}},
				outs:  []object{{"tag": "exit-0-"}},
				rules: []object{{"type": "field", "network": "udp", "port": "53", "outboundTag": action}},
			}
			cfg := p.config([]object{in}, nil, "exit-0-")
			tag := in["tag"].(string)
			addClientDNS(cfg, tag)
			rules := cfg["routing"].(object)["rules"].([]object)
			if len(rules) != 2 || rules[0]["outboundTag"] != action || rules[1]["port"] != "53" ||
				rules[1]["network"] != "tcp,udp" || rules[1]["outboundTag"] != "phone-dns" {
				t.Fatal("wrong DNS precedence", rules)
			}
			tags := rules[1]["inboundTag"].([]string)
			if len(tags) != 1 || tags[0] != tag {
				t.Fatal("DNS would affect other inbounds", tags)
			}
		}
	}
}

func TestScopedDNSDefaults(t *testing.T) {
	for _, inbound := range []string{"home-tproxy", "phone-tun"} {
		for _, tail := range [][]object{
			{{"type": "field", "network": "tcp", "outboundTag": "chosen"}, {"type": "field", "network": "udp", "outboundTag": "chosen"}},
			{{"type": "field", "inboundTag": []string{"home-tproxy", "phone-tun"}, "network": "udp, tcp", "outboundTag": "chosen"}},
			{{"type": "field", "inboundTag": []string{inbound}, "outboundTag": "chosen"}},
		} {
			for _, barrier := range []object{
				{"type": "field", "port": "53", "outboundTag": "chosen"},
				{"type": "field", "network": "udp", "outboundTag": "local"},
				{"type": "field", "network": "tcp,udp", "outboundTag": "deny"},
				{"type": "field", "inboundTag": []string{"local-client"}, "outboundTag": "chosen"},
				{"type": "field", "ip": []string{"1.1.1.1"}, "outboundTag": "chosen"},
			} {
				p := nativePlan{dns: object{}, rules: append([]object{barrier}, tail...), outs: []object{{"tag": "chosen", "protocol": "vless"}}}
				cfg := p.config(nil, nil, "chosen")
				addClientDNS(cfg, inbound)
				got := cfg["routing"].(object)["rules"].([]object)
				if len(got) != 2+len(tail) || got[0]["outboundTag"] != barrier["outboundTag"] ||
					got[1]["outboundTag"] != "phone-dns" || got[1]["inboundTag"].([]string)[0] != inbound {
					t.Fatal("wrong DNS scope or priority", got)
				}
			}
		}
	}
}

func TestDNSDefaultWithInterleavedResolverRules(t *testing.T) {
	for _, inbound := range []string{"home-tproxy", "phone-tun"} {
		other := object{"type": "field", "inboundTag": []string{"resolver-0"}, "outboundTag": "chosen"}
		profile := nativePlan{dns: object{}, outs: []object{{"tag": "chosen", "protocol": "vless"}},
			rules: []object{
				{"type": "field", "port": "53", "network": "tcp", "inboundTag": []string{"resolver-0", inbound}, "outboundTag": "deny"},
				other,
				{"type": "field", "network": "udp", "outboundTag": "chosen"},
				other,
				{"type": "field", "network": "tcp", "outboundTag": "chosen"},
				other,
			}}
		cfg := profile.config(nil, nil, "chosen")
		addClientDNS(cfg, inbound)
		got := cfg["routing"].(object)["rules"].([]object)
		if len(got) != 7 || got[0]["outboundTag"] != "deny" || got[2]["outboundTag"] != "phone-dns" ||
			got[3]["network"] != "udp" || got[5]["network"] != "tcp" {
			t.Fatal("resolver must precede LAN defaults but not an explicit block", got)
		}
		for _, j := range []int{1, 4, 6} {
			if got[j]["inboundTag"].([]string)[0] != "resolver-0" {
				t.Fatal("provider order changed")
			}
		}
	}
}

func TestConfirmFinalists(t *testing.T) {
	ok := func(ms int) Result { return Result{HTTPStatus: 204, MS: ms} }
	results := []Result{ok(22), ok(80), ok(45), ok(33), {Problem: Timeout}, {MS: 5, HTTPStatus: 204, ViaRelay: true}}
	count := 0
	confirmFinalists(context.Background(), results, 1, func(i int) Result {
		count++
		return map[int]Result{0: ok(600), 2: ok(41), 3: {Problem: Timeout}}[i]
	})
	if count != 3 || results[0].MS != 600 || results[2].MS != 45 {
		t.Fatal(results)
	}
	for _, i := range []int{1, 3, 4, 5} {
		if results[i].Accessible() {
			t.Fatal(i)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	confirmFinalists(ctx, results, 1, func(i int) Result { t.Fatal("cancelled"); return ok(1) })
	for _, r := range results {
		if r.Accessible() {
			t.Fatal("stale success")
		}
	}
}
