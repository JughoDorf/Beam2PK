package probe

import (
	"context"
	"slices"
	"strings"
	"testing"

	"beam2pk/internal/subs"
)

func TestProfileGroups(t *testing.T) {
	raw := `{"routing":{"balancers":[{"tag":"all","strategy":{"type":"leastLoad","settings":{"maxRTT":"5s","baselines":["300ms","600ms"],"tolerance":0.5}}}]},"burstObservatory":{"pingConfig":{"destination":"http://www.gstatic.com/generate_204","interval":"2m","timeout":"5s","sampling":3}}}`
	key := "balance:all"
	p := nativePlan{rules: []object{{"outboundTag": key}}, selectors: map[string][]int{key: {0, 1}}, outs: []object{{"tag": "exit-0-"}, {"tag": "exit-1-"}}, timings: map[int]int{0: 150, 1: 200}}
	if p.loadPolicy([]byte(raw)) != nil {
		t.Fatal("valid policy")
	}
	cfg := p.config(nil, []object{{"outboundTag": "exit-0-"}}, "exit-0-")
	if e := p.balance(cfg, "exit-0-", 1); e != nil {
		t.Fatal(e)
	}
	routing := cfg["routing"].(object)
	rs := routing["rules"].([]object)
	if rs[1]["balancerTag"] != key || rs[1]["outboundTag"] != nil || rs[0]["outboundTag"] != "exit-0-" || cfg["burstObservatory"] == nil || routing["balancers"].([]object)[0]["fallbackTag"] != "exit-0-" {
		t.Fatal("routing")
	}
	for _, bad := range []string{"127.0.0.1", "example.com", "foo.gstatic.com.invalid"} {
		if p.loadPolicy([]byte(strings.Replace(raw, "www.gstatic.com", bad, 1))) == nil {
			t.Fatal("target")
		}
	}
}

func TestHomeGroupChecksRealRoute(t *testing.T) {
	const key = "balance:main"
	p := &nativePlan{
		load:      map[string]object{key: {"type": "leastLoad"}},
		selectors: map[string][]int{key: {0, 1, 2}},
		rules: []object{
			{"type": "field", "network": "udp", "port": "443", "outboundTag": "deny"},
			{"type": "field", "domain": []string{"domain:example.org"}, "outboundTag": "local"},
			{"type": "field", "network": "tcp,udp", "outboundTag": key},
		},
	}
	cache := map[nativeKey]Result{}
	for i, name := range []string{"exit-0-", "exit-1-", "exit-2-", "exit-9-"} {
		p.exits = append(p.exits, subs.NativeExit{Node: subs.Node{Name: name}})
		out := object{"tag": name, "endpoint": i}
		p.outs = append(p.outs, out)
		cache[nativeCacheKey(out)] = Result{Problem: Timeout}
	}
	access := func(i, ms int) { cache[nativeCacheKey(p.outs[i])] = Result{HTTPStatus: 204, MS: ms} }
	access(3, 10) // Outside the provider's common group.
	build := func() (NativeSample, object, error) {
		s, e := (Runner{Gateway: true}).measureNative(context.Background(), p, cache)
		if e != nil {
			t.Fatal(e)
		}
		probes := []object{{"inboundTag": []string{"local-client"}, "outboundTag": "exit-9-"}, {"inboundTag": []string{"local-client"}, "outboundTag": "exit-9-"}}
		cfg := p.config(nil, probes, s.BestTag)
		return s, cfg, p.balance(cfg, s.BestTag, len(probes))
	}
	if s, _, e := build(); s.Accessible() || s.Passed != 0 || e != ErrAccess {
		t.Fatal("auxiliary exit certified an unavailable group", s, e)
	}
	access(1, 100)
	s, cfg, e := build()
	if e != nil || s.Passed != 1 || s.BestTag != "exit-1-" || cfg["burstObservatory"] != nil {
		t.Fatal("expected exactly one working route", s, e)
	}
	rules := cfg["routing"].(object)["rules"].([]object)
	for _, i := range []int{0, 1, 4} {
		if rules[i]["outboundTag"] != "exit-1-" || rules[i]["balancerTag"] != nil {
			t.Fatal("probe or catch-all mismatch", i)
		}
	}
	access(2, 80)
	s, cfg, e = build()
	if e != nil || s.Passed != 2 || s.BestTag != "exit-2-" {
		t.Fatal(s, e)
	}
	routing := cfg["routing"].(object)
	rules = routing["rules"].([]object)
	for _, i := range []int{0, 1, 4} {
		if rules[i]["balancerTag"] != key || rules[i]["outboundTag"] != nil {
			t.Fatal("wrong health route", i)
		}
	}
	if rules[0]["inboundTag"].([]string)[0] != "local-client" || rules[2]["outboundTag"] != "deny" || rules[3]["outboundTag"] != "local" {
		t.Fatal("provider or probe scope changed")
	}
	allowed := []string{"exit-1-", "exit-2-"}
	b := routing["balancers"].([]object)[0]
	if b["fallbackTag"] != s.BestTag || !slices.Equal(b["selector"].([]string), allowed) || !slices.Equal(cfg["burstObservatory"].(object)["subjectSelector"].([]string), allowed) {
		t.Fatal("unverified exit in group or observatory")
	}
}

func TestBalanceUnusedGroup(t *testing.T) {
	const main, extra = "balance:main", "balance:extra"
	for _, mode := range []string{"tproxy", "tun"} {
		t.Run(mode, func(t *testing.T) {
			p := nativePlan{
				load:      map[string]object{main: {"type": "leastLoad"}, extra: {"type": "leastLoad"}},
				selectors: map[string][]int{main: {0, 1}, extra: {2, 3}},
				outs:      []object{{"tag": "exit-0-"}, {"tag": "exit-1-"}, {"tag": "exit-2-"}, {"tag": "exit-3-"}},
				timings:   map[int]int{0: 50, 1: 60},
				rules:     []object{{"type": "field", "network": "tcp,udp", "outboundTag": main}},
			}
			if mode == "tun" {
				p.pinGroup(0)
			}
			build := func() (object, error) {
				cfg := p.config(nil, []object{{"outboundTag": "exit-0-"}}, "exit-0-")
				return cfg, p.balance(cfg, "exit-0-", 1)
			}
			if _, err := build(); err != nil {
				t.Fatalf("unreferenced empty group prevented startup: %v", err)
			}
			p.timings[2], p.timings[3] = 10, 20
			cfg, err := build()
			if err != nil {
				t.Fatal(err)
			}
			routing := cfg["routing"].(object)
			if mode == "tun" {
				if cfg["burstObservatory"] != nil || routing["balancers"] != nil {
					t.Fatal("unused group added background probes")
				}
			} else {
				bal := routing["balancers"].([]object)
				if len(bal) != 1 || bal[0]["tag"] != main || bal[0]["fallbackTag"] != "exit-0-" ||
					!slices.Equal(cfg["burstObservatory"].(object)["subjectSelector"].([]string), []string{"exit-0-", "exit-1-"}) {
					t.Fatal("primary routing or observers changed")
				}
			}
			// A domain-only group is reachable even if it is not the TCP default.
			p.rules = append([]object{{"type": "field", "domain": []string{"domain:work.invalid"}, "outboundTag": extra}}, p.rules...)
			cfg, err = build()
			if err != nil || cfg["routing"].(object)["rules"].([]object)[1]["balancerTag"] != extra {
				t.Fatal("domain-only route lost its group")
			}
			delete(p.timings, 2)
			delete(p.timings, 3)
			if _, err = build(); err != ErrAccess {
				t.Fatal("ignored unreachable required group")
			}
		})
	}
}

func TestDirectPriority(t *testing.T) {
	p := nativePlan{rules: []object{
		{"type": "field", "outboundTag": "deny", "network": "udp", "port": "443"},
		{"type": "field", "outboundTag": "deny", "ip": []string{"192.0.2.1"}},
		{"type": "field", "outboundTag": "balance:all", "ip": []string{"198.51.100.0/24"}},
		{"type": "field", "outboundTag": "local", "ip": []string{"192.0.2.0/24", "198.51.100.5", "203.0.113.1", "203.0.113.1"}},
		{"type": "field", "outboundTag": "deny", "domain": []string{"example.org"}},
		{"type": "field", "outboundTag": "local", "ip": []string{"203.0.113.10"}},
	}}
	got := p.directTCP()
	if len(got) != 1 || got[0].String() != "203.0.113.1/32" {
		t.Fatal(got)
	}
}
