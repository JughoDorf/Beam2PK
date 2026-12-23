package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
)

func TestUserRoutesValidate(t *testing.T) {
	for _, bad := range []RouteOptions{
		{Mode: "unknown"},
		{Mode: "custom", VPN: []string{"example.org."}, Direct: []string{"EXAMPLE.ORG"}},
		{Mode: "custom", VPN: []string{"203.0.113.1"}, Direct: []string{"203.0.113.1/32"}},
		{Mode: "custom", VPN: make([]string, 129)},
	} {
		if bad.Validate() != ErrRoutes {
			t.Fatal("accepted conflict", bad)
		}
	}
	for _, bad := range []string{"", "https://example.org", "*.domain.org", "ext:filename.dat:ru", "regexp:.*", "geoip:ru", "example.org,$host", "xn--p1ai", "example.org\nlocalhost", "example.-org", "example..org", "a/b", "2001:db8::1", "999.1.1.1", "127.0.0.1:22", "1.2.3.4/24"} {
		if (RouteOptions{Mode: "custom", Direct: []string{bad}}).Validate() != ErrRoutes {
			t.Fatal("invalid destination", bad)
		}
	}
	r := RouteOptions{Mode: "custom", Direct: []string{"XN--E1AFMKFD.XN--P1AI.", "192.0.2.0/24"}, VPN: []string{"example.org", "EXAMPLE.org", "198.51.100.5"}}
	lists, e := r.parse()
	if e != nil || !slices.Equal(lists[1].domains, []string{"domain:xn--e1afmkfd.xn--p1ai"}) || !slices.Equal(lists[0].domains, []string{"domain:example.org"}) || lists[0].ips[0] != "198.51.100.5/32" {
		t.Fatal(lists, e)
	}
}

func routeFixture() *nativePlan {
	const key = "balance:main"
	return &nativePlan{
		exits:     []subs.NativeExit{{Node: subs.Node{Name: "bad"}}, {Node: subs.Node{Name: "good"}}, {Node: subs.Node{Name: "aux"}}},
		outs:      []object{{"protocol": "freedom", "tag": "exit-0-", "test": 0}, {"protocol": "freedom", "tag": "exit-1-", "test": 1}, {"protocol": "freedom", "tag": "exit-2-", "test": 2}},
		pinIssues: make([]string, 3),
		selectors: map[string][]int{key: {0, 1}}, load: map[string]object{key: {"type": "leastLoad"}},
		rules: []object{
			{"type": "field", "domain": []string{"domain:provider.invalid"}, "outboundTag": "local"},
			{"type": "field", "network": "tcp,udp", "outboundTag": key},
		},
		timings:        map[int]int{0: 40, 1: 80, 2: 10},
		domainStrategy: "IPOnDemand",
		dns:            object{"queryStrategy": "UseIPv4"},
	}
}

func TestExcludeFailedGroupMember(t *testing.T) {
	p := routeFixture()
	p.rules = append([]object{{"type": "field", "domain": []string{"domain:fixed.invalid"}, "outboundTag": "exit-0-"}}, p.rules...)
	cache := map[nativeKey]Result{}
	for i, o := range p.outs {
		cache[nativeCacheKey(o)] = Result{MS: p.timings[i], HTTPStatus: 204}
	}
	if p.excludeExit("bad") != nil {
		t.Fatal("alternative available")
	}
	s, e := (Runner{Gateway: true}).measureNative(context.Background(), p, cache)
	if e != nil || s.Passed != 1 || s.Best != "good" || p.outs[0] != nil || p.rules[0]["outboundTag"] != "deny" {
		t.Fatal("failed exit reused", s, e)
	}
	cfg := p.config(nil, []object{{"outboundTag": s.BestTag}}, s.BestTag)
	if p.balance(cfg, s.BestTag, 1) != nil || cfg["burstObservatory"] != nil || cfg["routing"].(object)["rules"].([]object)[3]["outboundTag"] != "exit-1-" {
		t.Fatal(cfg)
	}
	if !errors.Is(p.excludeExit("good"), ErrAccess) {
		t.Fatal("auxiliary exit must not certify the main group")
	}
}

func TestExplicitExitCannotBeReplacedByAuxiliary(t *testing.T) {
	p := routeFixture()
	p.load, p.selectors = nil, nil
	p.rules[1]["outboundTag"] = "exit-1-"
	cache := map[nativeKey]Result{}
	for i, o := range p.outs {
		cache[nativeCacheKey(o)] = Result{MS: p.timings[i], HTTPStatus: 204}
	}
	s, err := (Runner{Gateway: true}).measureNative(context.Background(), p, cache)
	if err != nil || s.BestTag != "exit-1-" || s.Passed != 1 {
		t.Fatal("an auxiliary exit certified the explicit TCP target", s, err)
	}
	p.pinGroup(1)
	if !errors.Is(p.excludeExit("good"), ErrAccess) {
		t.Fatal("single explicit TCP exit has no alternative")
	}
}

func TestOverridesKeepHealthAndProfile(t *testing.T) {
	for _, mode := range []string{"provider", "custom", "global"} {
		for _, tun := range []bool{true, false} {
			p := routeFixture()
			opts := RouteOptions{Mode: mode, VPN: []string{"blocked.example", "203.0.113.4/32"}, Direct: []string{"example.org", "198.51.100.0/24"}}
			r := Runner{Gateway: true, phoneTUN: tun, Routing: opts}
			const tag = "exit-0-"
			plan, e := r.sessionPolicy(p, tag)
			if e != nil {
				t.Fatal(e)
			}
			first := []object{{"type": "field", "domain": []string{"full:example.org"}, "inboundTag": []string{"local-client"}, "outboundTag": tag}}
			cfg := plan.config(nil, first, tag)
			if tun {
				plan.pinGroup(0)
			}
			if e := plan.balance(cfg, tag, 1); e != nil {
				t.Fatal(e)
			}
			rules := cfg["routing"].(object)["rules"].([]object)
			if rules[0]["inboundTag"].([]string)[0] != "local-client" || rules[0]["outboundTag"] == "local" {
				t.Fatal("health not protected")
			}
			switch mode {
			case "provider":
				if len(rules) != 3 || rules[1]["domain"].([]string)[0] != "domain:provider.invalid" {
					t.Fatal(rules)
				}
			case "custom":
				if len(rules) != 7 || rules[5]["domain"].([]string)[0] != "domain:provider.invalid" || rules[2]["outboundTag"] != "local" || rules[4]["outboundTag"] != "local" {
					t.Fatal(rules)
				}
				for _, idx := range []int{1, 3, 6} {
					if rules[idx]["outboundTag"] != rules[0]["outboundTag"] || rules[idx]["balancerTag"] != rules[0]["balancerTag"] {
						t.Fatal(rules)
					}
				}
			case "global":
				if cfg["dns"] != nil || len(rules) != 4 || rules[3]["outboundTag"] != tag || cfg["burstObservatory"] != nil {
					t.Fatal(cfg)
				}
			}
			if len(p.rules) != 2 || p.rules[1]["outboundTag"] != "balance:main" || len(p.selectors["balance:main"]) != 2 || p.dns == nil {
				t.Fatal("source mutated")
			}
		}
	}
}

func TestManagedNoProviderDAT(t *testing.T) {
	raw := []byte(`{"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[{"outboundTag":"direct","ip":["geoip:direct"]},{"network":"tcp,udp","balancerTag":"all"}],"balancers":[{"tag":"all","selector":["v"]}]}}`)
	p := routeFixture()
	p.exits[0].Tag = "v"
	p.load = map[string]object{"balance:all": {"type": "leastLoad"}}
	dir := t.TempDir()
	if err := p.provider(context.Background(), raw, dir); err != ErrXray {
		t.Fatal("missing required DAT for provider", err)
	}
	if err := p.providerRules(context.Background(), raw, dir, true); err != nil || p.tcpGroup() != "balance:all" {
		t.Fatal("managed mode depends on provider DAT", err)
	}
	r := Runner{Gateway: true, Routing: RouteOptions{Mode: "ru"}, executable: filepath.Join(dir, "b2xcore")}
	if _, err := r.sessionPolicy(p, "exit-0-"); !errors.Is(err, routing.ErrRegion) {
		t.Fatal("silent fallback", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), []byte{10, 4, 10, 2, 'R', 'U'}, 0600); err != nil {
		t.Fatal(err)
	}
	plan, e := r.sessionPolicy(p, "exit-0-")
	if e != nil || plan.rules[3]["ip"].([]string)[0] != "geoip:ru" {
		t.Fatal("RU tag", e)
	}
	if e := os.Mkdir(filepath.Join(dir, "rules"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "rules", "ru-lan.txt"), []byte("0.0.0.0/0\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := r.sessionPolicy(p, "exit-0-"); e != routing.ErrRegion {
		t.Fatal("ignored corrupt export", e)
	}
}

func TestEmbeddedDomains(t *testing.T) {
	names, e := routing.RegionalDomains()
	if e != nil || len(names) != 1193 {
		t.Fatal(len(names), e)
	}
	for _, want := range []string{"domain:ru", "domain:xn--p1ai", "domain:su", "domain:2gis.com", "full:1l-hit.mail.ru"} {
		if !slices.Contains(names, want) {
			t.Fatal("domain missing", want)
		}
	}
}

func TestRegionalRealCore(t *testing.T) {
	exe := os.Getenv("BEAM2PK_TEST_XRAY")
	if exe == "" {
		t.Skip("set BEAM2PK_TEST_XRAY")
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "deployment", "keenetic", "data", "ru-lan.txt"))
	if os.IsNotExist(err) {
		t.Skip("no optional RU export")
	}
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.Mkdir(filepath.Join(dir, "rules"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "rules", "ru-lan.txt"), data, 0600); err != nil {
		t.Fatal(err)
	}
	r := Runner{executable: filepath.Join(dir, "b2xcore"), Routing: RouteOptions{Mode: "ru"}, Gateway: true}
	p, err := r.sessionPolicy(routeFixture(), "exit-0-")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(p.rules[3]["ip"].([]string)); n != 13129 {
		t.Fatal(n)
	}
	cfg := p.config([]object{xInbound(17890, "local-client", nil)}, nil, "exit-0-")
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "run", "-test", "-format", "json", "-config", "stdin:")
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(b)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
}
