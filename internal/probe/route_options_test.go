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
	"strings"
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
	p.load = nil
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
	if e != nil || plan.rules[3]["ip"].([]string)[0] != "geoip:ru" || plan.region.Path() != "" {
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

// Auxiliary VLESS exits are legal in a profile, but are never substitutes for
// the default TCP group. Its observer must not run with panel-managed routes.
const managedFixture = `{
	"remarks":"main",
	"outbounds":[
		{"protocol":"vless","tag":"primary-1","settings":{"address":"first.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"},"streamSettings":{"network":"tcp"}},
		{"protocol":"vless","tag":"other","settings":{"address":"other.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"},"streamSettings":{"network":"tcp"}}
	],
	"routing":{
		"rules":[{"network":"tcp,udp","balancerTag":"main"}],
		"balancers":[{"tag":"main","selector":["primary-"],"strategy":{"type":"leastLoad","settings":{"maxRTT":"5s"}}}]
	},
	"burstObservatory":{"pingConfig":{"destination":"https://unsupported.invalid/generate_204","interval":"2m","timeout":"5s","sampling":1}}
}`

// Exercise the exact server plan before starting any executable. A failed
// lookup or incompatible provider rule must not resolve a second host.
func TestRouterPinnedXrayPlan(t *testing.T) {
	s, err := subs.Parse([]byte(managedFixture))
	if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 2 {
		t.Fatal("invalid fixture", err)
	}
	for _, mode := range []string{"tun", "tproxy"} {
		for _, tc := range []struct {
			route   string
			member  int
			dnsFail bool
			want    error
		}{
			{"provider", 0, false, nil},
			{"provider", 1, false, ErrExitPolicy},
			{"custom", 1, false, ErrExitPolicy},
			{"ru", 1, false, nil},
			{"global", 0, true, ErrAddress},
		} {
			t.Run(mode+"/"+tc.route+"/"+s.Nodes[tc.member].Host, func(t *testing.T) {
				target := s.Nodes[tc.member]
				profile := s.Profiles[0]
				profile.Pinned = target.Name
				calls := 0
				r := Runner{Gateway: true, phoneTUN: mode == "tun", scopedTProxy: mode == "tproxy",
					Routing: RouteOptions{Mode: tc.route}, executable: filepath.Join(t.TempDir(), "unused")}
				r.pin = func(_ context.Context, n subs.Node) (subs.Node, error) {
					calls++
					if n.Name != target.Name || n.Host != target.Host {
						t.Fatal("resolved another server")
					}
					if tc.dnsFail {
						return subs.Node{}, subs.ErrAddress
					}
					n.Host = "127.0.0.1"
					return n, nil
				}
				p, err := r.nativePlan(t.Context(), profile, s.Nodes, true)
				if err != tc.want {
					t.Fatal("wrong plan result", err)
				}
				if tc.want == ErrExitPolicy {
					if calls != 0 || p != nil {
						t.Fatal("resolved an exit before validating the policy")
					}
					return
				}
				if calls != 1 {
					t.Fatal("wrong lookup count", calls)
				}
				if tc.dnsFail {
					if p != nil {
						t.Fatal("switched after failed lookup")
					}
					return
				}
				if p == nil || len(p.exits) != 1 || p.exits[0].Node.Name != target.Name ||
					len(p.outs) != 1 || len(p.endpoints) != 1 || p.endpoints[0] != "127.0.0.1:443" ||
					len(p.selectors) != 0 || p.load != nil || p.ping != nil {
					t.Fatal("unselected outbound or background observation in pinned plan")
				}
				if tc.route == "provider" && (len(p.rules) != 1 || p.rules[0]["outboundTag"] != p.outs[0]["tag"]) {
					t.Fatal("provider group not bound to the selected exit")
				}
			})
		}
	}
}

func TestManagedPrimaryWithoutObserver(t *testing.T) {
	s, err := subs.Parse([]byte(managedFixture))
	if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 2 {
		t.Fatal("bad fixture", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), []byte{10, 4, 10, 2, 'R', 'U'}, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var queriedOther bool
	r := Runner{Gateway: true, executable: filepath.Join(dir, "b2xcore"), pin: func(_ context.Context, n subs.Node) (subs.Node, error) {
		if n.Host == "other.invalid" {
			queriedOther = true
		}
		return n, nil
	}}
	for _, mode := range []string{"provider", "custom", "global", "ru", "services"} {
		queriedOther = false
		r.Routing = RouteOptions{Mode: mode}
		if mode == "services" {
			r.Routing.Presets = []string{"chatgpt"}
		}
		p, e := r.nativePlan(ctx, s.Profiles[0], s.Nodes, true)
		if mode == "provider" || mode == "custom" {
			if !queriedOther || e != errNativeBalance || !errors.Is(e, ErrProfile) || strings.Contains(e.Error(), "unsupported.invalid") {
				t.Fatal("observer validation", mode, e)
			}
			continue
		}
		if e != nil || queriedOther || p.outs[1] != nil || p.tcpGroup() != "balance:main" || p.load != nil || p.ping != nil {
			t.Fatal("unexpected managed plan", mode, e)
		}
		cache := map[nativeKey]Result{
			nativeCacheKey(p.outs[0]): {Problem: Timeout},
		}
		if res, e := r.measureNative(ctx, p, cache); e != nil || res.Accessible() || res.Passed != 0 {
			t.Fatal("auxiliary certified failed primary", res, e)
		}
		cache[nativeCacheKey(p.outs[0])] = Result{HTTPStatus: 204, MS: 100}
		res, e := r.measureNative(ctx, p, cache)
		if e != nil || res.BestTag != "exit-0-" || res.Passed != 1 || res.MS != 100 {
			t.Fatal("selected auxiliary", res, e)
		}
		plan, e := r.sessionPolicy(p, res.BestTag)
		if e != nil {
			t.Fatal(e)
		}
		cfg := plan.config(nil, nil, res.BestTag)
		if len(plan.outs) != 1 || plan.outs[0]["tag"] != res.BestTag || len(p.outs) != 2 || len(cfg["outbounds"].([]object)) != 3 {
			t.Fatal("managed session must keep just the chosen exit, deny and direct")
		}
		fallback := res.BestTag
		if mode == "services" {
			fallback = "local"
		}
		if err := plan.balance(cfg, res.BestTag, 0); err != nil || cfg["burstObservatory"] != nil || cfg["routing"].(object)["balancers"] != nil || plan.rules[len(plan.rules)-1]["outboundTag"] != fallback {
			t.Fatal("managed policy", mode, err)
		}
		if e := p.excludeExit(p.exits[0].Node.Name); !errors.Is(e, ErrAccess) {
			t.Fatal("retried outside group", e)
		}
	}
}

func TestNativeProfileErrors(t *testing.T) {
	s, err := subs.Parse([]byte(managedFixture))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, from, to string
		miss           bool
		want           error
	}{
		{"VLESS", `"network":"tcp"`, `"network":"tcp","unknown":true`, false, errNativeExits},
		{"rules", `"tcp,udp"`, `true`, false, errNativeRules},
		{"missing group", `"selector":["primary-"]`, `"selector":["missing"]`, false, errNativeSkipped},
		{"DNS group", "", "", true, ErrAddress},
		{"DNS explicit", `"balancerTag":"main"`, `"outboundTag":"primary-1"`, true, ErrAddress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Runner{Gateway: true, Routing: RouteOptions{Mode: "ru"}, pin: func(_ context.Context, n subs.Node) (subs.Node, error) {
				if tc.miss && n.Host == "first.invalid" {
					return subs.Node{}, subs.ErrAddress
				}
				return n, nil
			}}
			p := s.Profiles[0]
			p.XrayJSON = []byte(strings.Replace(managedFixture, tc.from, tc.to, 1))
			_, e := r.nativePlan(context.Background(), p, s.Nodes, true)
			if e != tc.want || (tc.want != ErrAddress && !errors.Is(e, ErrProfile)) {
				t.Fatal(e)
			}
		})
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

func TestRegionalPolicyOffload(t *testing.T) {
	dir := t.TempDir()
	data, e := os.ReadFile(filepath.Join("..", "..", "deployment", "keenetic", "data", "ru-lan.txt"))
	if e != nil || os.Mkdir(filepath.Join(dir, "rules"), 0700) != nil || os.WriteFile(filepath.Join(dir, "rules", "ru-lan.txt"), data, 0600) != nil {
		t.Fatal("regional test input", e)
	}
	for _, mode := range []string{"ru", "services", "global", "provider", "custom"} {
		r := Runner{Gateway: true, Routing: RouteOptions{Mode: mode}, executable: filepath.Join(dir, "b2xcore")}
		if mode == "services" {
			r.Routing.Presets = []string{"ai"}
		}
		if mode == "ru" || mode == "custom" {
			r.Routing.Direct = []string{"192.0.2.0/24"}
		}
		for _, kind := range []string{"tproxy", "tun", "local"} {
			r.phoneTUN, r.LocalOnly = kind == "tun", kind == "local"
			p, err := r.sessionPolicy(routeFixture(), "exit-0-")
			if err != nil {
				t.Fatal(mode, kind, err)
			}
			want := kind == "tproxy" && (mode == "ru" || mode == "services")
			if (p.region.Path() != "") != want {
				t.Fatal("incorrect kernel routing", mode, kind)
			}
			if want {
				text, e := p.region.Text()
				if e != nil || strings.Contains(text, "192.0.2.0/24") || p.rules[3]["outboundTag"] != "local" {
					t.Fatal("incorrect direct prefix source", mode)
				}
			}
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
	cfg := p.config([]object{xInbound(17890, "local-client", nil), transparentXray(TrialPort, "ru")}, nil, "exit-0-")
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
