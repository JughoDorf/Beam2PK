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
		addPhoneDNS(cfg)
		rules := cfg["routing"].(object)["rules"].([]object)
		if dns != nil {
			if len(rules) != 3 || rules[0]["port"] != "53" || rules[0]["inboundTag"].([]string)[0] != "phone-tun" || rules[0]["outboundTag"] != "phone-dns" {
				t.Fatal(rules)
			}
			rules = rules[1:]
		}
		if len(rules) != 2 || rules[0]["outboundTag"] != "exit-1-" || rules[1]["outboundTag"] != "exit-1-" || cfg["burstObservatory"] != nil {
			t.Fatal(cfg)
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
