package probe

import (
	"strings"

	"beam2pk/internal/routing"
)

// Old identifiers are still used in network.json and boot records. Do not
// expand a saved single-service choice until its owner selects the group.
var legacyMembers = map[string][]string{
	"ai":    {"chatgpt", "claude", "gemini"},
	"video": {"youtube"},
}

// Expand once at startup. Match only service-specific domains. In particular,
// sending Epic downloads through VPN does not include unrelated Akamai users.
var serviceDomains = func() map[string][]string {
	domains := map[string][]string{
		"chatgpt": {"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"},
		"claude":  {"claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"},
		"gemini":  {"gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com"},
		"youtube": {"youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com",
			"youtubei.googleapis.com", "youtube.googleapis.com", "yt3.ggpht.com", "youtubeeducation.com"},
		"video": {"twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"},
		"work":  {"github.com", "githubusercontent.com", "gitlab.com", "notion.so", "notion.site"},
		"games": {"epicgames.com", "epicgames-download1.akamaized.net", "battle.net", "blizzard.com",
			"riotgames.com", "riotcdn.net", "leagueoflegends.com", "playvalorant.com"},
		"chat": {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
			"slack.com", "slack-edge.com"},
	}
	for group, members := range legacyMembers {
		for _, member := range members {
			domains[group] = append(domains[group], domains[member]...)
		}
	}
	return domains
}()

// Only the selective mode can send a list of presets. Unknown IDs and an
// empty selection must not silently turn a VPN request into direct access.
func (o RouteOptions) validPresets() bool {
	catalog := serviceDomains
	if o.Mode == "smart" {
		catalog = smartDomains
	} else if o.Mode != "services" {
		return len(o.Presets) == 0
	}
	if len(o.Presets) > len(catalog) || len(o.Presets)+len(o.VPN) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, id := range o.Presets {
		if catalog[id] == nil || seen[id] {
			return false
		}
		seen[id] = true
	}
	for group, members := range legacyMembers {
		if seen[group] {
			for _, member := range members {
				if seen[member] {
					return false
				}
			}
		}
	}
	return true
}

func reservedDomain(name string) bool {
	for _, suffix := range []string{".ru", ".su", ".xn--p1ai", ".local", ".lan", ".home.arpa"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	for _, rule := range routing.SteamDomains() {
		kind, host, _ := strings.Cut(rule, ":")
		if name == host || kind == "domain" && strings.HasSuffix(name, "."+host) {
			return true
		}
	}
	return name == "home.arpa"
}
