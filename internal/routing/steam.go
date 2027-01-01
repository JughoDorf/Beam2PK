package routing

// Only service-specific suffixes. A shared CDN or a game port by itself
// does not identify Steam. Keep third-party CDN matches exact.
func SteamDomains() []string {
	return []string{
		"domain:steampowered.com", "domain:steamcommunity.com", "domain:steamcontent.com",
		"domain:steamstatic.com", "domain:steamgames.com", "domain:steamusercontent.com",
		"domain:steamserver.net", "domain:steam-chat.com", "domain:steam-api.com",
		"domain:steamconnecttest.com", "domain:steam.tv", "domain:s.team", "domain:steamdeck.com",
		"domain:valvesoftware.com", "domain:valve.net",
		"full:steamcdn-a.akamaihd.net", "full:steamcommunity-a.akamaihd.net",
		"full:steamstore-a.akamaihd.net", "full:steamuserimages-a.akamaihd.net",
		"full:steamusercontent-a.akamaihd.net", "full:steampipe.akamaized.net",
		"full:steambroadcast.akamaized.net", "full:steammobile.akamaized.net",
	}
}
