package probe

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
	"go.yaml.in/yaml/v3"
)

func TestMihomoGuardedNetwork(t *testing.T) {
	for _, tc := range []struct {
		cidr string
		free bool
	}{
		{"198.18.0.0/15", false}, {"198.18.0.2/32", false}, {"198.18.0.4/30", true}, {"192.168.10.0/24", true},
	} {
		_, n, _ := net.ParseCIDR(tc.cidr)
		if freeMihomoRange([]net.Addr{n}) != tc.free {
			t.Fatal(tc.cidr)
		}
	}
	for _, r := range []Runner{{}, {Gateway: true, LocalOnly: true}} {
		for _, mode := range []string{"tproxy", "tun"} {
			if s, _, err := r.StartMihomoNetwork(t.Context(), mode, subs.Node{UDP: true}, 0, 0); s != nil || err != ErrProfile {
				t.Fatal("diagnostic scope accepted")
			}
		}
	}
	if _, _, err := GatewayRunner().StartMihomoNetwork(t.Context(), "local", subs.Node{UDP: true}, 0, 0); err != ErrProfile {
		t.Fatal("unknown transport")
	}
	for _, mode := range []string{"provider", "unknown"} {
		r := GatewayRunner()
		r.Routing.Mode = mode
		if err := r.mihomoPolicy(baseConfig(nil, nil)); err != ErrRoutes {
			t.Fatal(mode)
		}
	}
}

func TestMihomoNetworkConfig(t *testing.T) {
	n := subs.Node{Name: "selected-vless", Host: "127.0.0.1", Port: 12345, UUID: "11111111-2222-4333-8444-555555555555", Network: "tcp", Type: "vless", UDP: true}
	for _, o := range []RouteOptions{
		{Mode: "ru", Direct: []string{"demo.example", "203.0.113.1"}},
		{Mode: "services", Presets: []string{"youtube"}, VPN: []string{"test.example"}},
		{Mode: "global"},
		{Mode: "custom", VPN: []string{"vpn.example"}, Direct: []string{"test.example"}},
	} {
		for _, mode := range []string{"tproxy", "tun"} {
			t.Run(mode+"-"+o.Mode, func(t *testing.T) {
				r := GatewayRunner()
				r.Routing = o
				r.SplitRU = o.Mode == "ru" || o.Mode == "services"
				cfg := baseConfig([]subs.Node{n}, nil)
				if err := r.mihomoPolicy(cfg); err != nil {
					t.Fatal(err)
				}
				if mode == "tun" {
					configureMihomoTUN(cfg)
					tun := cfg["tun"].(map[string]any)
					if cfg["listeners"] != nil || tun["enable"] != true || tun["device"] != TUNName || tun["stack"] != "system" || tun["mtu"] != 1400 || tun["dns-mode"] != "disabled" || len(tun["dns-hijack"].([]string)) != 0 {
						t.Fatal(tun)
					}
					for _, k := range []string{"auto-route", "auto-redirect", "auto-detect-interface", "strict-route", "gso"} {
						if tun[k] != false {
							t.Fatal(k)
						}
					}
					if cfg["dns"].(map[string]any)["enable"] != false {
						t.Fatal("unexpected DNS")
					}
				} else {
					configureTrial(cfg)
					if cfg["tun"].(map[string]bool)["enable"] || cfg["listeners"] == nil {
						t.Fatal("wrong listener")
					}
				}
				configureFallback(cfg, controllerAddress, r.target)
				cfg["mixed-port"] = 17890
				rules := cfg["rules"].([]string)
				for _, rule := range rules[:2] {
					if !strings.HasSuffix(rule, ",selected-vless") {
						t.Fatal("health check bypass", rule)
					}
				}
				end := "MATCH,AUTO_OUT"
				if o.Mode == "services" {
					end = "MATCH,DIRECT"
					ix := slices.Index(rules, "DOMAIN-SUFFIX,test.example,AUTO_OUT")
					if ix < 1 || ix <= slices.Index(rules, "RULE-SET,ru-ips,DIRECT,no-resolve") {
						t.Fatal("services precedence")
					}
				}
				if r.SplitRU != (cfg["rule-providers"] != nil) || rules[len(rules)-1] != end {
					t.Fatal("default route")
				}
				if o.Mode == "ru" && !slices.Contains(rules, "IP-CIDR,203.0.113.1/32,DIRECT,no-resolve") {
					t.Fatal("lost direct rule")
				}
				if o.Mode == "custom" && !slices.Contains(rules, "DOMAIN-SUFFIX,vpn.example,AUTO_OUT") {
					t.Fatal("lost VPN rule")
				}
				if cfg["tcp-concurrent"] != false || cfg["allow-lan"] != false || cfg["find-process-mode"] != "off" {
					t.Fatal("unexpected extra work")
				}
				exe := os.Getenv("BEAM2PK_TEST_CORE")
				if exe == "" || o.Mode != "services" {
					return
				}
				dir := t.TempDir()
				if err := routing.Stage(filepath.Join("..", "..", "deployment", "keenetic", "data"), dir); err != nil {
					t.Fatal(err)
				}
				data, err := yaml.Marshal(cfg)
				if err != nil {
					t.Fatal(err)
				}
				file := filepath.Join(dir, "check.yaml")
				if err = os.WriteFile(file, data, 0600); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
				defer cancel()
				// Syntax only. Do not start a TUN device, listener or external connection.
				cmd := exec.CommandContext(ctx, exe, "-t", "-d", dir, "-f", file)
				hide(cmd)
				if out, e := cmd.CombinedOutput(); e != nil {
					t.Fatalf("config rejected %v %s", e, out)
				}
			})
		}
	}
}
