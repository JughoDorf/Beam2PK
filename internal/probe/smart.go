package probe

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"beam2pk/internal/subs"
)

// The guarded peer is a single NAT router. A second peer requires its own
// selector and guard. Never extend this match to the entire tunnel subnet.
const SmartSource = "10.214.84.2/32"

var smartDomains = map[string][]string{
	"chatgpt":   {"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "oaistatsig.com", "openaimerge.com"},
	"youtube":   serviceDomains["youtube"],
	"discord":   {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com", "discordstatus.com", "discord.gift"},
	"instagram": {"instagram.com", "cdninstagram.com", "ig.me", "instagram.c10r.facebook.com"},
	"spotify":   {"spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net", "spotify.link", "spotify.net", "spotifycharts.com", "spoti.fi"},
	"google":    {"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "google.ru", "google.co.uk", "g.co"},
	"steam":     {"steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamserver.net", "steamusercontent.com", "steam-chat.com", "steamgames.com", "steamcdn-a.akamaihd.net", "steamuserimages-a.akamaihd.net"},
	// Individually opt-in. Reuse only individual service lists. Never
	// include a shared CDN suffix or the parent Google zone for Gemini.
	"claude":     serviceDomains["claude"],
	"gemini":     serviceDomains["gemini"],
	"perplexity": {"perplexity.ai", "pplx.ai"},
	"twitch":     {"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net"},
	"netflix":    {"netflix.com", "netflix.net", "nflxext.com", "nflximg.com", "nflximg.net", "nflxso.net", "nflxvideo.net"},
	"tiktok":     {"tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokv.us"},
	"telegram":   {"telegram.org", "telegram.me", "t.me", "telesco.pe", "telegra.ph", "telegram-cdn.org"},
	"whatsapp":   {"whatsapp.com", "whatsapp.net", "wa.me"},
	"facebook":   {"facebook.com", "facebook.net", "fb.com", "fbcdn.net", "messenger.com", "m.me"},
	"x":          {"x.com", "twitter.com", "twimg.com", "t.co"},
	"reddit":     {"reddit.com", "redditmedia.com", "redditstatic.com", "redd.it"},
	"github":     {"github.com", "githubusercontent.com", "githubassets.com", "ghcr.io", "github.dev"},
	"gitlab":     {"gitlab.com", "gitlab-static.net"},
	"notion":     {"notion.so", "notion.com", "notion.site", "notion-static.com"},
	"slack":      {"slack.com", "slack-edge.com", "slack-imgs.com", "slack-files.com"},
	"epic":       {"epicgames.com", "epicgames-download1.akamaized.net", "epicgames.dev", "fortnite.com"},
	"battlenet":  {"battle.net", "blizzard.com", "blzstatic.com", "blizzardcdn.com"},
	"riot":       {"riotgames.com", "riotcdn.net", "leagueoflegends.com", "playvalorant.com"},
}

// Expose the actual compiler catalogue only when opening the editor.
func SmartCatalog() map[string][]string { return smartDomains }

func smartConflicts(l [2]destinations) error {
	for _, rule := range l[0].domains {
		name := strings.TrimPrefix(rule, "domain:")
		for _, suffix := range []string{"local", "localdomain", "lan", "home.arpa", "localhost", "internal", "in-addr.arpa", "ip6.arpa"} {
			if selectionSuffix(name, suffix) {
				return ErrRoutes
			}
		}
		for _, other := range l[1].domains {
			d := strings.TrimPrefix(other, "domain:")
			if selectionSuffix(name, d) || selectionSuffix(d, name) {
				return ErrRoutes
			}
		}
	}
	for _, rule := range l[0].ips {
		ip := netip.MustParsePrefix(rule)
		if ip.Bits() < 8 || bypassedNetwork(ip) {
			return ErrRoutes
		}
		for _, n := range []string{"100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15"} {
			if ip.Overlaps(netip.MustParsePrefix(n)) {
				return ErrRoutes
			}
		}
		for _, other := range l[1].ips {
			if ip.Overlaps(netip.MustParsePrefix(other)) {
				return ErrRoutes
			}
		}
	}
	return nil
}

// A version identifies only the desired client list. It is never a receipt
// or evidence that a second router actually installed it.
type SmartKit struct {
	Revision string   `json:"revision"`
	Domains  []string `json:"domains"`
	Prefixes []string `json:"prefixes"`
}

var ErrSmartKit = errors.New("Для умной раздачи сохраните Умный VPN без прямых исключений и укажите публичный IPv4 сервера WireGuard. Исключите сети, включающие адрес сервера.")

func (o RouteOptions) SmartKit(endpoint string) (SmartKit, error) {
	var k SmartKit
	l, e := o.parse()
	ip, err := netip.ParseAddr(endpoint)
	if e != nil || o.Mode != "smart" || len(o.Direct) > 0 || err != nil || !ip.Is4() || bypassedNetwork(netip.PrefixFrom(ip, 32)) {
		return k, ErrSmartKit
	}
	for _, n := range l[0].ips {
		if netip.MustParsePrefix(n).Contains(ip) {
			return SmartKit{}, ErrSmartKit
		}
		k.Prefixes = append(k.Prefixes, n)
	}
	for _, d := range l[0].domains {
		k.Domains = append(k.Domains, strings.TrimPrefix(d, "domain:"))
	}
	sort.Strings(k.Domains)
	sort.Strings(k.Prefixes)
	sum := sha256.Sum256([]byte("wg-smart-v1\n" + strings.Join(k.Domains, "\n") + "\n--\n" + strings.Join(k.Prefixes, "\n")))
	k.Revision = fmt.Sprintf("%x", sum[:6])
	return k, nil
}

// Compile only explicit denials from Xray. Do not run provider resolvers,
// install provider exits or import a balancer in selective mode.
func (r Runner) smartBlocks(ctx context.Context, raw []byte) ([]object, error) {
	var d struct {
		Outbounds []struct{ Tag, Protocol string }
		Routing   struct{ Rules []json.RawMessage }
		DNS       struct{ Hosts map[string]json.RawMessage }
	}
	if json.Unmarshal(raw, &d) != nil || len(d.Routing.Rules) > 512 {
		return nil, errNativeRules
	}
	blocked := map[string]bool{}
	for _, out := range d.Outbounds {
		if out.Protocol == "blackhole" && out.Tag != "" {
			blocked[out.Tag] = true
		}
	}
	rules := []json.RawMessage{}
	for _, item := range d.Routing.Rules {
		var rule struct{ OutboundTag string }
		if json.Unmarshal(item, &rule) != nil {
			return nil, errNativeRules
		}
		if blocked[rule.OutboundTag] {
			rules = append(rules, item)
		}
	}
	names, e := subs.BlockedHostGroups(d.DNS.Hosts)
	if e != nil {
		return nil, ErrProviderDNS
	}
	if len(names) > 0 {
		b, _ := json.Marshal(object{"domain": names, "outboundTag": "stop"})
		rules = append(rules, b)
		blocked["stop"] = true
	}
	if len(rules) == 0 {
		return nil, nil
	}
	var outs []object
	for name := range blocked {
		outs = append(outs, object{"tag": name, "protocol": "blackhole"})
	}
	body, e := json.Marshal(object{"outbounds": outs, "routing": object{"rules": rules}})
	if e != nil {
		return nil, errNativeRules
	}
	var deny nativePlan
	if e = deny.providerRules(ctx, body, r.assetDir(), false); e != nil {
		return nil, e
	}
	if deny.skipped != 0 || len(deny.rules) != len(rules) {
		return nil, errNativeSkipped
	}
	return deny.rules, nil
}
