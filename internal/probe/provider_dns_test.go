package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/subs"
)

const dnsFixture = `{"remarks":"fixture",
	"dns":{"tag":"local-client","disableFallbackIfMatch":true,"hosts":{"dns.example.invalid":"1.1.1.1"},
	"servers":[{"address":"https://dns.example.invalid/dns-query","skipFallback":true,
	"domains":["domain:example.org"],"queryStrategy":"UseIPv4","expectedIPs":["8.8.8.0/24"]},"9.9.9.9"]},
	"outbounds":[{"protocol":"vless","tag":"vpn","settings":{"address":"first.invalid","port":443,
	"id":"11111111-2222-4333-8444-555555555555","encryption":"none"},"streamSettings":{"network":"tcp"}},
	{"protocol":"freedom","tag":"direct"}],
	"routing":{"rules":[{"inboundTag":["local-client"],"outboundTag":"vpn"},
	{"domain":["domain:example.ru"],"outboundTag":"direct"},{"network":"tcp,udp","outboundTag":"vpn"}]}}`

// A synthetic geosite.dat with one full-domain entry. No public DNS, real
// subscription or provider assets are required even when running Xray.
func TestDNSBlockedCategory(t *testing.T) {
	dir := t.TempDir()
	data := []byte(`{"dns":{"hosts":{"geosite:ad":"127.0.0.1","dns.example.invalid":"1.1.1.1"},
		"servers":["https://1.1.1.1/dns-query","https://8.8.8.8/dns-query","https://9.9.9.9/dns-query"]}}`)
	p := nativePlan{}
	if err := p.provider(t.Context(), data, dir); !errors.Is(err, ErrProviderDNS) {
		t.Fatal("missing geosite category must stop activation", err)
	}
	const domain = "blocked.invalid"
	entry := append([]byte{8, 3, 18, byte(len(domain))}, domain...)
	site := append([]byte{10, 2, 'A', 'D', 18, byte(len(entry))}, entry...)
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), append([]byte{10, byte(len(site))}, site...), 0600); err != nil {
		t.Fatal(err)
	}
	p = nativePlan{}
	if err := p.provider(t.Context(), data, dir); err != nil || p.skipped != 0 {
		t.Fatal("DNS mapping", err)
	}
	hosts := p.dns["hosts"].(map[string][]string)
	if hosts["geosite:ad"][0] != "#3" || hosts["dns.example.invalid"][0] != "1.1.1.1" {
		t.Fatal("unexpected hosts")
	}
	exe := os.Getenv("BEAM2PK_TEST_XRAY")
	if exe == "" {
		return
	}
	// Force even an erroneous fallback to stay on loopback.
	p.dns["servers"] = []string{"127.0.0.1"}
	ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.LocalAddr().(*net.UDPAddr)
	ln.Close()
	in := object{"protocol": "dokodemo-door", "listen": "127.0.0.1", "port": addr.Port, "tag": "home-tproxy",
		"settings": object{"address": "127.0.0.1", "port": 53, "network": "udp"}}
	cfg := p.config([]object{in}, nil, "deny")
	addClientDNS(cfg, "home-tproxy")
	input, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "run", "-format", "json", "-config", "stdin:")
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+dir)
	cmd.Dir, cmd.Stdin = dir, bytes.NewReader(input)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		cmd.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	}()
	q := []byte("\x23\x14\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07blocked\x07invalid\x00\x00\x01\x00\x01")
	buf := make([]byte, 512)
	for i := 0; i < 20 && ctx.Err() == nil; i++ {
		time.Sleep(50 * time.Millisecond)
		c, e := net.DialUDP("udp4", nil, addr)
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(140 * time.Millisecond))
		_, e = c.Write(q)
		if e != nil {
			c.Close()
			continue
		}
		n, e := c.Read(buf)
		c.Close()
		if e != nil {
			continue
		}
		if n < 12 || !bytes.Equal(q[:2], buf[:2]) || buf[2]&0x80 == 0 || buf[3]&15 != 3 || buf[6] != 0 || buf[7] != 0 {
			t.Fatalf("expected NXDOMAIN with no answers, received %x", buf[:n])
		}
		t.Log("Xray replied NXDOMAIN for a blocked category")
		return
	}
	t.Fatal("no DNS response")
}

func TestProviderDNSPinnedPlan(t *testing.T) {
	s, err := subs.Parse([]byte(dnsFixture))
	if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 1 {
		t.Fatal("fixture", err)
	}
	for _, mode := range []string{"tun", "tproxy"} {
		t.Run(mode, func(t *testing.T) {
			r := Runner{Gateway: true, phoneTUN: mode == "tun", scopedTProxy: mode == "tproxy",
				Routing: RouteOptions{Mode: "provider"}, pin: func(_ context.Context, n subs.Node) (subs.Node, error) {
					n.Host = "127.0.0.1"
					return n, nil
				}}
			p := s.Profiles[0]
			p.Pinned = s.Nodes[0].Name
			plan, err := r.nativePlan(t.Context(), p, s.Nodes, true)
			if err != nil {
				t.Fatal(err)
			}
			if len(plan.rules) != 3 || plan.rules[1]["outboundTag"] != "local" ||
				plan.rules[0]["outboundTag"] != plan.outs[0]["tag"] || plan.dns["tag"] == "local-client" ||
				plan.rules[0]["inboundTag"].([]string)[0] != plan.dns["tag"] {
				t.Fatal("DNS or direct rule changed")
			}
			in := transparentXray(TrialPort, "provider")
			if mode == "tun" {
				in = tunInbound()
			}
			cfg := plan.config([]object{in}, nil, "exit-0-")
			addClientDNS(cfg, in["tag"].(string))
			if len(cfg["routing"].(object)["rules"].([]object)) != 4 {
				t.Fatal("resolver must not override explicit routes")
			}
			rules := cfg["routing"].(object)["rules"].([]object)
			if rules[1]["outboundTag"] != "local" || rules[2]["outboundTag"] != "phone-dns" ||
				rules[3]["outboundTag"] != "exit-0-" || rules[2]["inboundTag"].([]string)[0] != in["tag"] {
				t.Fatal("DNS is masked by a general VPN rule or captures an explicit route")
			}
			if exe := os.Getenv("BEAM2PK_TEST_XRAY"); exe != "" {
				data, err := json.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, exe, "run", "-test", "-format", "json", "-config", "stdin:")
				cmd.Stdin = bytes.NewReader(data)
				if msg, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("Xray -test: %v %s", err, msg)
				}
				t.Log("Xray accepted provider DNS")
			}
			p.XrayJSON = []byte(strings.Replace(dnsFixture, "9.9.9.9", "127.0.0.1", 1))
			_, err = r.nativePlan(t.Context(), p, s.Nodes, true)
			msg := ProviderDNSMessage(fmt.Errorf("sensitive: %w", err))
			if !errors.Is(err, ErrProfile) || !errors.Is(err, ErrProviderDNS) || !strings.Contains(msg, "№2") ||
				strings.Contains(msg, "sensitive") || strings.Contains(msg, "127.0.0.1") {
				t.Fatal("DNS warning was lost or leaked details", err)
			}
			r.Routing.Mode = "ru"
			if alt, err := r.nativePlan(t.Context(), p, s.Nodes, true); err != nil || alt.dns != nil || len(alt.outs) != 1 {
				t.Fatal("regional mode inherited DNS", err)
			}
		})
	}
}

func TestClientInboundRules(t *testing.T) {
	raw := strings.NewReplacer(
		`"remarks":"main",`, `"remarks":"main","inbounds":[{"protocol":"socks","tag":"socks"},
			{"protocol":"http","tag":"http"},{"protocol":"socks","tag":"aux"}],`,
		`"rules":[`, `"rules":[{"inboundTag":["other-client"],"balancerTag":"other-group"},
			{"inboundTag":["http","socks"],"domain":["domain:example.org"],"balancerTag":"main"},
			{"inboundTag":["aux"],"outboundTag":"local-free"},`,
		`"balancers":[`, `"balancers":[{"tag":"other-group","selector":["other"]},`,
		`"outbounds":[`, `"outbounds":[{"protocol":"freedom","tag":"local-free"},`,
	).Replace(managedFixture)
	s, err := subs.Parse([]byte(raw))
	if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 2 {
		t.Fatal("fixture", err)
	}
	p := s.Profiles[0]
	p.Pinned = s.Nodes[0].Name
	r := Runner{Gateway: true, Routing: RouteOptions{Mode: "provider"}, pin: func(_ context.Context, n subs.Node) (subs.Node, error) {
		if n.Host != "first.invalid" {
			t.Fatal("unselected server contacted")
		}
		n.Host = "127.0.0.1"
		return n, nil
	}}
	for _, tun := range []bool{false, true} {
		r.phoneTUN, r.scopedTProxy = tun, !tun
		plan, err := r.nativePlan(t.Context(), p, s.Nodes, true)
		if err != nil || len(plan.outs) != 1 || len(plan.rules) != 2 || plan.skipped != 0 {
			t.Fatal("unexpected rules", err)
		}
		names := plan.rules[0]["inboundTag"].([]string)
		if len(names) != 2 || names[0] != "phone-tun" || names[1] != "home-tproxy" {
			t.Fatal("diagnostic input leaked")
		}
		for _, rule := range plan.rules {
			if rule["outboundTag"] != plan.outs[0]["tag"] {
				t.Fatal("wrong exit")
			}
		}
	}
	for _, tc := range []struct {
		from, to string
		want     error
	}{
		{`["http","socks"]`, `["http"]`, errNativeSkipped},
		{`["other-client"]`, `["http","socks"]`, ErrExitPolicy},
		{`"tag":"http"`, `"tag":"ambiguous"`, errNativeSkipped},
	} {
		p.XrayJSON = []byte(strings.Replace(raw, tc.from, tc.to, 1))
		if _, err := r.nativePlan(t.Context(), p, s.Nodes, true); !errors.Is(err, tc.want) {
			t.Fatal("unsafe merge", tc, err)
		}
	}
}

// Supply an offline pair containing the named groups for the optional
// integration test. The synthetic profile never leaves this process, except
// for the normalized JSON passed to Xray's config validator over stdin.
func TestProviderCategoryRoutes(t *testing.T) {
	dir, exe := os.Getenv("BEAM2PK_TEST_GEODIR"), os.Getenv("BEAM2PK_TEST_XRAY")
	if dir == "" || exe == "" {
		t.Skip("requires optional offline category fixture and Xray")
	}
	const profile = `{
		"remarks":"isolated",
		"inbounds":[{"protocol":"socks","tag":"socks"},{"protocol":"http","tag":"http"},{"protocol":"socks","tag":"aux"}],
		"dns":{"queryStrategy":"UseIPv4","hosts":{"dns.example.invalid":"1.1.1.1","geosite:win-spy":"127.0.0.1",
			"geosite:torrent":"127.0.0.2","geosite:twitch-ads":"::1"},
			"servers":["https://1.1.1.1/dns-query",{"address":"https://8.8.8.8/dns-query","domains":["geosite:twitch-ads"]},
			{"address":"https://9.9.9.9/dns-query","domains":["geosite:whitelist"]}]},
		"outbounds":[
			{"protocol":"vless","tag":"selected","settings":{"address":"first.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"},"streamSettings":{"network":"tcp"}},
			{"protocol":"vless","tag":"secondary","settings":{"address":"second.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"},"streamSettings":{"network":"tcp"}},
			{"protocol":"blackhole","tag":"blocked"},{"protocol":"freedom","tag":"bypass"}],
		"routing":{"domainStrategy":"IPIfNonMatch",
		"balancers":[{"tag":"primary","selector":["selected"]},{"tag":"unused","selector":["secondary"]}],
		"rules":[
			{"inboundTag":["other"],"balancerTag":"unused"},
			{"domain":["domain:example.org"],"outboundTag":"bypass"},
			{"domain":["geosite:win-spy","geosite:torrent"],"outboundTag":"blocked"},
			{"domain":["geosite:twitch-ads"],"balancerTag":"primary"},
			{"domain":["geosite:whitelist"],"outboundTag":"bypass"},
			{"ip":["geoip:private","geoip:direct"],"outboundTag":"bypass"},
			{"ip":["1.1.1.1"],"port":"443","balancerTag":"primary"},
			{"ip":["9.9.9.9"],"port":"443","outboundTag":"bypass"},
			{"protocol":["bittorrent"],"outboundTag":"bypass"},
			{"inboundTag":["aux"],"outboundTag":"bypass"},
			{"network":"tcp,udp","balancerTag":"primary"}]}}`
	s, err := subs.Parse([]byte(profile))
	if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 2 {
		t.Fatal("fixture", err)
	}
	p := s.Profiles[0]
	p.Pinned = s.Nodes[0].Name
	for _, tun := range []bool{false, true} {
		r := Runner{assets: dir, Gateway: true, phoneTUN: tun, scopedTProxy: !tun, Routing: RouteOptions{Mode: "provider"},
			pin: func(_ context.Context, n subs.Node) (subs.Node, error) {
				if n.Host != "first.invalid" {
					t.Fatal("wrong pin")
				}
				n.Host = "127.0.0.1"
				return n, nil
			}}
		plan, err := r.nativePlan(t.Context(), p, s.Nodes, true)
		if err != nil || len(plan.outs) != 1 || len(plan.rules) != 9 || plan.skipped != 0 {
			t.Fatal("provider plan", err)
		}
		in := transparentXray(TrialPort, "provider")
		if tun {
			in = tunInbound()
		}
		cfg := plan.config([]object{xInbound(19080, "local-client", nil), in}, nil, plan.outs[0]["tag"].(string))
		addClientDNS(cfg, in["tag"].(string))
		encoded, err := json.Marshal(cfg)
		if err != nil || bytes.Contains(encoded, []byte("second.invalid")) {
			t.Fatal("unsafe config", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		cmd := exec.CommandContext(ctx, exe, "run", "-test", "-format", "json", "-config", "stdin:")
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+dir)
		cmd.Stdin = bytes.NewReader(encoded)
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatal("Xray -test", err, string(out))
		}
		t.Log("Xray accepted provider categories", in["tag"])
	}
}
