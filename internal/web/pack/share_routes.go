package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"beam2pk/internal/routing"
)

// Build the export on the developer PC. A request on the router only writes the
// embedded bytes. No file parsing, DNS lookups, peer access or router calls.
// These are product budgets for a first deployment, not hardware guarantees.
const domainLimit = 48
const routeLimit = 64

// Keep TLDs separate. A broad DNS rule can create many dynamic destinations.
const starter = `
ya.ru yandex.ru yandex.com yandex.net yastatic.net yandex.st
vk.com vk.ru vk.cc vk.me vkuser.net vkuseraudio.net
vkuserlive.net vkuservideo.net cdn-vk.net ok.ru mail.ru dzen.ru
gosuslugi.ru mos.ru nalog.gov.ru pochta.ru rzd.ru cbr.ru
sberbank.ru sber.ru tbank.ru tinkoff.ru vtb.ru alfabank.ru
ozon.ru ozon.com ozonusercontent.com wildberries.ru wb.ru avito.ru
2gis.ru 2gis.com kinopoisk.ru rutube.ru ivi.ru ivi.tv
megafon.ru beeline.ru mts.ru rt.ru ria.ru rbc.ru
`

// Prefer these exact prefixes from the pinned RU data before selecting
// larger blocks by address count. Never round a range or add a supernet.
const preferred = `
5.255.224.0/23 5.255.248.0/23 5.255.252.0/22 77.88.52.0/22
87.250.224.0/22 87.250.240.0/20 93.158.128.0/23 95.108.128.0/20
213.180.192.0/20 87.240.128.0/18 93.186.224.0/20 94.100.176.0/20
217.69.128.0/20 95.163.128.0/20 185.138.252.0/22 194.54.12.0/22
`

type clientRoutePlan struct {
	Domains  []string `json:"domains"`
	Zones    []string `json:"zones"`
	Networks int      `json:"networks"`
	Total    int      `json:"total"`
	BAT      string   `json:"bat"`
}

func clientRouteData(path string) ([]byte, error) {
	domains, err := routing.RegionalDomains()
	if err != nil {
		return nil, err
	}
	networks, err := routing.ReadRegionalPrefixes(path)
	if err != nil {
		return nil, err
	}
	plan := clientRoutePlan{Domains: strings.Fields(starter), Zones: []string{"ru", "xn--p1ai", "su"}, Total: len(networks)}
	allowed := make(map[string]bool)
	for _, entry := range domains {
		// Keenetic includes subdomains. A full: rule must never be widened.
		if name, ok := strings.CutPrefix(entry, "domain:"); ok {
			allowed[name] = true
		}
	}
	seen := make(map[string]bool)
	if len(plan.Domains) == 0 || len(plan.Domains) > domainLimit {
		return nil, errors.New("invalid client DNS list size")
	}
	for _, name := range plan.Zones {
		if !allowed[name] {
			return nil, routing.ErrRegion
		}
	}
	for _, name := range plan.Domains {
		_, suffix, _ := strings.Cut(name, ".")
		if seen[name] || suffix == "" || !(allowed[name] || strings.HasSuffix(name, ".ru")) {
			return nil, fmt.Errorf("unverified client domain %q", name)
		}
		seen[name] = true
	}
	first := make(map[string]bool)
	for _, s := range strings.Fields(preferred) {
		first[s] = true
	}
	// Most addresses covered within the remaining budget. This is not a
	// measure of actual traffic. Stable ordering for same-length prefixes.
	sort.SliceStable(networks, func(i, j int) bool {
		a, b := networks[i], networks[j]
		if first[a] != first[b] {
			return first[a]
		}
		return netip.MustParsePrefix(a).Bits() < netip.MustParsePrefix(b).Bits()
	})
	if len(networks) < routeLimit {
		return nil, routing.ErrRegion
	}
	var bat strings.Builder
	for _, s := range networks[:routeLimit] {
		delete(first, s)
		p := netip.MustParsePrefix(s)
		if p.Bits() < 8 || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() {
			return nil, routing.ErrRegion
		}
		// The client owner chooses the local ISP interface at import.
		mask := net.IP(net.CIDRMask(p.Bits(), 32))
		fmt.Fprintf(&bat, "route ADD %s MASK %s 0.0.0.0\r\n", p.Addr(), mask)
		plan.Networks++
	}
	if len(first) != 0 {
		return nil, errors.New("pinned client networks changed, review before release")
	}
	plan.BAT = bat.String()
	return json.MarshalIndent(plan, "", "  ")
}
