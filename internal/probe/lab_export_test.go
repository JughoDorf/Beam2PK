package probe

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"beam2pk/internal/subs"
	"go.yaml.in/yaml/v3"
)

// TestExportLabClients is an opt-in fixture writer for a disposable Linux VM
// without an uplink. It never starts a core or changes the host network. The
// two destination IPs must be owned by the isolated responder namespaces.
// Both clients share the same ports, so run one client at a time.
func TestExportLabClients(t *testing.T) {
	dir := os.Getenv("BEAM2PK_LAB_EXPORT")
	if dir == "" {
		t.Skip("set BEAM2PK_LAB_EXPORT to an unused absolute directory in the lab")
	}
	if !filepath.IsAbs(dir) || strings.HasPrefix(filepath.ToSlash(dir), "//") {
		t.Fatal("expected a local absolute directory")
	}
	const input = `{
		"remarks": "Lab",
		"inbounds":[{"protocol":"http","tag":"http"},{"protocol":"socks","tag":"socks"}],
		"outbounds": [{
			"protocol": "vless", "tag": "lab",
			"settings": {"address":"fixture.invalid","port":19090,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"},
			"streamSettings": {"network":"tcp"}
		},{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"}],
		"dns":{"tag":"dns-profile","queryStrategy":"UseIPv4","disableFallbackIfMatch":true,
			"hosts":{"dns.lab.invalid":"93.184.216.34","only.invalid":"93.184.216.35"},
			"servers":[{"address":"93.184.216.34","domains":["domain:beam.invalid"],"skipFallback":true},"93.184.216.35"]},
		"routing": {"rules":[
			{"inboundTag":["dns-profile"],"outboundTag":"lab"},
			{"domain":["full:blocked.chatgpt.com"],"outboundTag":"block"},
			{"domain":["full:switch.invalid"],"outboundTag":"direct"},
			{"domain":["domain:browser.invalid","domain:login.invalid","domain:messenger.invalid","domain:media.invalid","domain:download.invalid"],"outboundTag":"lab"},
			{"domain":["full:unrelated.invalid","full:api.openai.com"],"outboundTag":"direct"},
			{"ip":["93.184.216.35/32"],"outboundTag":"direct"},
			{"inboundTag":["http","socks"],"network":"udp","outboundTag":"lab"},
			{"inboundTag":["http","socks"],"network":"tcp","outboundTag":"lab"}]}
	}`
	sub, err := subs.Parse([]byte(input))
	if err != nil || len(sub.Profiles) != 1 || len(sub.Nodes) != 1 {
		t.Fatal("expected a single VLESS profile and exit", err)
	}
	profile := sub.Profiles[0]
	profile.Pinned = sub.Nodes[0].Name
	const resolver = `{"inboundTag":["dns-profile"],"outboundTag":"lab"}`
	revised := strings.NewReplacer(
		`"full:switch.invalid"],"outboundTag":"direct"`, `"full:switch.invalid"],"outboundTag":"lab"`,
		resolver+",", "", `"network":"tcp","outboundTag":"lab"}]`, `"network":"tcp","outboundTag":"lab"},`+resolver+"]",
	).Replace(input)
	if !strings.Contains(revised, resolver+"]") {
		t.Fatal("missing trailing resolver")
	}
	changed, err := subs.Parse([]byte(revised))
	if err != nil || len(changed.Profiles) != 1 || len(changed.Nodes) != 1 || changed.Nodes[0].Name != profile.Pinned {
		t.Fatal("expected same server after rule revision", err)
	}
	changed.Profiles[0].Pinned = profile.Pinned
	pin := func(_ context.Context, n subs.Node) (subs.Node, error) {
		if n.Host != "fixture.invalid" || n.Port != 19090 || n.Type != "vless" ||
			n.Network != "tcp" || n.TLS || !n.UDP || n.Via != nil {
			return subs.Node{}, ErrProfile
		}
		n.Host = "127.0.0.1"
		return n, nil
	}
	node, err := pin(t.Context(), sub.Nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	node.Name = "selected-vless"
	files := make(map[string][]byte, 4)
	for _, mode := range []string{"tun", "tproxy"} {
		r := Runner{
			Gateway: true, phoneTUN: mode == "tun", scopedTProxy: mode == "tproxy",
			target: endpoint, alternate: secondEndpoint, pin: pin,
			Routing: RouteOptions{Mode: "global", CheckSelection: true},
		}
		files["mihomo-"+mode+".yaml"] = labMihomoClient(t, r, node)
		files["xray-global-"+mode+".json"] = labXrayClient(t, r, profile, sub.Nodes)
		for _, name := range []string{"smart", "peer", "off"} {
			r.Routing = RouteOptions{Mode: "smart", Presets: []string{"youtube"}, CheckSelection: true, SmartPeer: name == "peer"}
			if name != "off" {
				r.Routing.VPN = []string{"93.184.216.34/32"}
			}
			files["xray-"+name+"-"+mode+".json"] = labXrayClient(t, r, profile, sub.Nodes)
			files["mihomo-"+name+"-"+mode+".yaml"] = labMihomoClient(t, r, node)
		}
		// Matching common policy for comparing explicit SOCKS5h and LAN
		// routes on a shared address, without importing provider YAML rules.
		r.Routing = RouteOptions{Mode: "custom", CheckSelection: true,
			VPN:    []string{"browser.invalid", "login.invalid", "messenger.invalid", "media.invalid", "download.invalid"},
			Direct: []string{"unrelated.invalid", "93.184.216.35/32"}}
		files["mihomo-split-"+mode+".yaml"] = labMihomoClient(t, r, node)
		r.Routing = RouteOptions{Mode: "provider", CheckSelection: true}
		files["xray-default-"+mode+".json"] = labXrayClient(t, r, profile, sub.Nodes)
		files["xray-revised-"+mode+".json"] = labXrayClient(t, r, changed.Profiles[0], changed.Nodes)
		r.Routing.ChatVPN = true
		files["xray-"+mode+".json"] = labXrayClient(t, r, profile, sub.Nodes)
	}
	// Require a fresh private directory and never overwrite an existing file.
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal(name, writeErr, closeErr)
		}
		t.Logf("%s exported, %d bytes", name, len(data))
	}
}

func labMihomoClient(t *testing.T, r Runner, node subs.Node) []byte {
	t.Helper()
	cfg := baseConfig([]subs.Node{node}, nil)
	if err := r.mihomoPolicy(cfg); err != nil {
		t.Fatal(err)
	}
	if r.phoneTUN {
		configureMihomoTUN(cfg)
	} else {
		configureTrial(cfg)
	}
	// Keep the real scoped rule order, substituting only inert health
	// matchers. The fallback's own HTTP 204 server lives in the VM.
	rules := cfg["rules"].([]string)
	for i, target := range []string{r.target, r.alternate} {
		u, err := url.Parse(target)
		if err != nil || u.Hostname() == "" || i >= len(rules) || !strings.Contains(rules[i], u.Hostname()) {
			t.Fatal("missing local-client health rule")
		}
		rules[i] = strings.ReplaceAll(rules[i], u.Hostname(), labHealthNames[i])
	}
	configureFallback(cfg, controllerAddress, "http://127.0.0.1:19091/generate_204")
	if r.Routing.Mode == "smart" {
		r.quicMihomo(cfg)
	}
	cfg["mixed-port"] = 17890
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var labHealthNames = [...]string{"primary.invalid", "secondary.invalid"}

func labXrayClient(t *testing.T, r Runner, profile subs.Profile, nodes []subs.Node) []byte {
	t.Helper()
	plan, err := r.nativePlan(t.Context(), profile, nodes, true)
	if err != nil || len(plan.outs) != 1 {
		t.Fatal("pinned exit", err)
	}
	tag := plan.outs[0]["tag"].(string)
	policy, err := r.sessionPolicy(plan, tag)
	if err != nil {
		t.Fatal(err)
	}
	var first []object
	for _, name := range labHealthNames {
		rule, err := xCheckRule("https://"+name+"/generate_204", tag)
		if err != nil {
			t.Fatal(err)
		}
		rule["inboundTag"] = []string{"local-client"}
		first = append(first, rule)
	}
	in := transparentXray(TrialPort, r.Routing.Mode)
	if r.phoneTUN {
		in = tunInbound()
		if r.Routing.Mode == "global" {
			delete(in, "sniffing")
		}
	}
	cfg := policy.config([]object{xInbound(17890, "local-client", nil), in}, first, tag)
	if r.phoneTUN {
		policy.pinGroup(0)
	}
	if err := policy.balance(cfg, tag, len(first)); err != nil {
		t.Fatal(err)
	}
	addClientDNS(cfg, in["tag"].(string))
	if r.Routing.Mode == "smart" {
		r.quicXray(cfg)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}
