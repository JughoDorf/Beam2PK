package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
)

func TestManagedCandidateScope(t *testing.T) {
	// Sixteen exits in one profile, two of which belong to the default
	// group. An unresolved member must never make auxiliary exits eligible.
	var outs []string
	for i := range 16 {
		tag := "aux"
		if i == 3 || i == 14 {
			tag = "main"
		}
		outs = append(outs, fmt.Sprintf(`{"protocol":"vless","tag":"%s-%d","settings":{"address":"node%d.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}}`, tag, i, i))
	}
	raw := `{"remarks":"group","outbounds":[` + strings.Join(outs, ",") + `],"routing":{"rules":[{"network":"udp","outboundTag":"aux-0"},{"network":"tcp","balancerTag":"default"}],"balancers":[{"tag":"default","selector":["main-"]}]}}`
	s, err := subs.Parse([]byte(raw))
	if err != nil || len(s.Profiles) != 1 || len(s.Nodes) != 16 {
		t.Fatal("bad fixture", err, len(s.Nodes))
	}
	var calls []string
	r := Runner{Gateway: true, concurrency: 1, Routing: RouteOptions{Mode: "ru"}, pin: func(_ context.Context, n subs.Node) (subs.Node, error) {
		calls = append(calls, n.Host)
		if n.Host == "node3.invalid" {
			return subs.Node{}, subs.ErrAddress
		}
		return n, nil
	}}
	p, err := r.nativePlan(t.Context(), s.Profiles[0], s.Nodes, true)
	if err != nil || !slices.Equal(calls, []string{"node3.invalid", "node14.invalid"}) || !slices.Equal(p.selectors[p.tcpGroup()], []int{14}) {
		t.Fatal("queried outside group or lost viable exit", calls, err)
	}
	if !errors.Is(p.excludeExit(p.exits[14].Node.Name), ErrAccess) {
		t.Fatal("unrelated fallback admitted")
	}
}

func TestServiceRoutesValidate(t *testing.T) {
	for _, o := range []RouteOptions{
		{Mode: "services"}, {Mode: "services", Presets: []string{"unknown"}},
		{Mode: "services", Presets: []string{"youtube", "youtube"}},
		{Mode: "services", Direct: []string{"hello.org"}},
		{Mode: "global", Presets: []string{"chatgpt"}},
		{Mode: "ru", VPN: []string{"work.example"}},
		{Mode: "services", VPN: []string{"shop.ru."}},
		{Mode: "services", VPN: []string{"store.STEAMPOWERED.com"}},
	} {
		if o.Validate() != ErrRoutes {
			t.Fatalf("accepted %#v", o)
		}
	}
	o := RouteOptions{Mode: "services", Presets: []string{"chatgpt", "claude", "gemini", "youtube"},
		VPN: []string{"OPENAI.COM", "video.example", "198.51.100.2"}, Direct: []string{"chatgpt.com"}}
	p, err := o.parse()
	if err != nil || !slices.Equal(p[0].ips, []string{"198.51.100.2/32"}) {
		t.Fatal(err, p)
	}
	if !slices.Equal(p[1].domains, []string{"domain:chatgpt.com"}) || slices.Contains(p[0].domains, "domain:chatgpt.com") {
		t.Fatal("direct exception overridden by preset")
	}
	found := map[string]bool{}
	for _, v := range p[0].domains {
		if found[v] || !routeDomain(strings.TrimPrefix(v, "domain:")) {
			t.Fatal("bad service domain", v)
		}
		found[v] = true
	}
	for _, name := range []string{"openai.com", "googlevideo.com", "claude.ai", "gemini.google.com", "video.example"} {
		if !found["domain:"+name] {
			t.Fatal("missing", name)
		}
	}
	for _, name := range []string{"google.com", "googleapis.com", "cloudflare.com", "akamaihd.net"} {
		if found["domain:"+name] || reservedDomain(name) {
			t.Fatal("broad CDN match", name)
		}
	}
	r := Runner{Gateway: true, Routing: o, executable: filepath.Join(t.TempDir(), "xray")}
	if _, err := r.sessionPolicy(routeFixture(), "exit-0-"); !errors.Is(err, routing.ErrRegion) {
		t.Fatal("missing RU data ignored", err)
	}
}

func TestServiceGroups(t *testing.T) {
	// Lock the previous selections independently of the group definitions.
	chatgpt := []string{"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"}
	claude := []string{"claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"}
	gemini := []string{"gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com"}
	youtube := []string{"youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com",
		"youtubei.googleapis.com", "youtube.googleapis.com", "yt3.ggpht.com", "youtubeeducation.com"}
	for id, want := range map[string][]string{
		"chatgpt": chatgpt, "claude": claude, "gemini": gemini, "youtube": youtube,
		"ai":    slices.Concat(chatgpt, claude, gemini),
		"video": slices.Concat(youtube, []string{"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"}),
		"work":  {"github.com", "githubusercontent.com", "gitlab.com", "notion.so", "notion.site"},
		"games": {"epicgames.com", "epicgames-download1.akamaized.net", "battle.net", "blizzard.com",
			"riotgames.com", "riotcdn.net", "leagueoflegends.com", "playvalorant.com"},
		"chat": {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
			"slack.com", "slack-edge.com"},
	} {
		t.Run(id, func(t *testing.T) {
			o := RouteOptions{Mode: "services", Presets: []string{id}}
			lists, err := o.parse()
			if err != nil || len(lists[0].ips)+len(lists[1].ips)+len(lists[1].domains) != 0 {
				t.Fatal(err, lists)
			}
			got := lists[0].domains
			if len(got) != len(want) {
				t.Fatalf("domains %v, want %v", got, want)
			}
			for _, name := range want {
				if !routeDomain(name) || reservedDomain(name) || !slices.Contains(got, "domain:"+name) {
					t.Fatal("invalid, reserved or missing domain", name)
				}
			}
		})
	}
	for _, ids := range [][]string{
		{"ai", "chatgpt"}, {"claude", "ai"}, {"ai", "gemini"}, {"youtube", "video"}, {"video", "youtube"},
		{"chat", "chat"}, {"games", "games"}, {"ai", "nonsense"}, {"twitch"}, {"epicgames"},
	} {
		if (RouteOptions{Mode: "services", Presets: ids}).Validate() != ErrRoutes {
			t.Errorf("conflicting or unsupported IDs accepted: %v", ids)
		}
	}
	for _, ids := range [][]string{
		{"ai", "video", "chat", "games"}, {"youtube", "ai"}, {"chatgpt", "claude", "video", "games", "chat"},
	} {
		if err := (RouteOptions{Mode: "services", Presets: ids}).Validate(); err != nil {
			t.Errorf("%v: %v", ids, err)
		}
	}
}

// Exercise the installed core, with both outbounds replaced by local HTTP
// responders. The destination names are sent to SOCKS only, never resolved.
func TestServicePathsRealCore(t *testing.T) {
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
	responder := func(label string) string {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, label) }))
		t.Cleanup(server.Close)
		return server.Listener.Addr().String()
	}
	endpoints := map[string]string{"local": responder("direct"), "exit-0-": responder("vpn")}
	for _, tc := range []struct {
		name    string
		presets []string
	}{
		{"ru", nil},
		{"services", []string{"youtube", "chatgpt"}},
		{"groups", []string{"ai", "video", "games", "chat"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := RouteOptions{Mode: "ru"}
			if tc.presets != nil {
				o.Mode = "services"
				o.Presets = tc.presets
				o.VPN = []string{"work.example", "203.0.113.0/24"}
			} else {
				o.Direct = []string{"files.example", "198.51.100.9"}
			}
			r := Runner{Gateway: true, Routing: o, executable: filepath.Join(dir, "xray")}
			p, err := r.sessionPolicy(routeFixture(), "exit-0-")
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			in := xInbound(ln.Addr().(*net.TCPAddr).Port, "local-client", nil)
			// Exercise the same HTTP host matching as TUN, without
			// creating an interface or touching the system routes.
			in["sniffing"] = tunInbound()["sniffing"]
			ln.Close()
			check, err := xCheckRule("https://health.example/generate_204", "exit-0-")
			if err != nil {
				t.Fatal(err)
			}
			check["inboundTag"] = []string{"local-client"}
			cfg := p.config([]object{in}, []object{check}, "exit-0-")
			for _, out := range cfg["outbounds"].([]object) {
				if out["protocol"] == "blackhole" {
					continue
				}
				target := endpoints[out["tag"].(string)]
				if target == "" {
					t.Fatal("unexpected outbound")
				}
				out["protocol"] = "freedom"
				out["settings"] = object{"redirect": target}
			}
			r.executable = exe
			proc, err := r.launchXray(t.Context(), t.Context(), cfg, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer proc.Stop()
			if err = proc.ready(t.Context(), addr); err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: addr})}}
			fallback := "vpn"
			if o.Mode == "services" {
				fallback = "direct"
			}
			checkHTTP := func(target, host, want string) {
				t.Helper()
				req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+target+"/", nil)
				if e != nil {
					t.Fatal(e)
				}
				req.Host = host
				resp, e := client.Do(req)
				if e != nil {
					t.Fatal(host, e)
				}
				b, e := io.ReadAll(resp.Body)
				resp.Body.Close()
				if e != nil || string(b) != want {
					t.Errorf("%s (%s) -> %q want %s, %v", host, target, b, want, e)
				}
			}
			for host, want := range map[string]string{
				"192.168.3.15": "direct", "store.steampowered.com": "direct", "cdn.steamcontent.com": "direct",
				"steamcdn-a.akamaihd.net": "direct", "test.ru": "direct", "2gis.com": "direct", "test.xn--p1ai": "direct",
				"api.openai.com": "vpn", "r1.googlevideo.com": "vpn", "www.youtube.com": "vpn",
				"health.example": "vpn", "sub.work.example": "vpn", "203.0.113.4": "vpn", "files.example": "direct",
				"198.51.100.9": "direct", "unrelated.example": fallback, "other.akamaihd.net": fallback, "notsteamcommunity.com": fallback,
			} {
				checkHTTP(host, host, want)
			}
			for host, want := range map[string]string{
				"store.steampowered.com": "direct", "test.ru": "direct", "api.openai.com": "vpn",
				"www.youtube.com": "vpn", "unlisted.example": fallback,
			} {
				checkHTTP("198.51.100.70", host, want)
			}
			if o.Mode == "services" {
				// Old selections must keep their narrower behavior, even after
				// restarting the same core with the expanded catalog.
				want := "direct"
				if tc.name == "groups" {
					want = "vpn"
				}
				for _, host := range []string{"api.anthropic.com", "gemini.google.com", "www.twitch.tv",
					"video-weaver.test.hls.ttvnw.net", "store.epicgames.com", "account.battle.net",
					"auth.riotgames.com", "gateway.discord.gg", "workspace.slack.com"} {
					checkHTTP(host, host, want)
				}
				for _, host := range []string{"other.akamaized.net", "notdiscord.com", "www.google.com", "other.googleapis.com"} {
					checkHTTP(host, host, "direct")
				}
				// A user CIDR covering the server must not invert RU or Steam.
				for _, host := range []string{"store.steampowered.com", "test.ru", "2gis.com"} {
					checkHTTP("203.0.113.4", host, "direct")
				}
			}
		})
	}
}
