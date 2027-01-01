package subs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Only fixed descriptions and a one-based server index can leave the
// parser. Never include resolver addresses, raw JSON or provider labels.
type dnsIssue struct {
	server int
	reason string
	cause  error
}

func (d *dnsIssue) Error() string {
	if d.server == 0 {
		return "DNS подписки. " + d.reason
	}
	return fmt.Sprintf("DNS подписки, сервер №%d. %s", d.server, d.reason)
}

func (d *dnsIssue) Unwrap() error { return d.cause }

func DNSHint(err error) string {
	var issue *dnsIssue
	if errors.As(err, &issue) && issue != nil {
		return issue.Error()
	}
	return ""
}

type resolverOptions struct {
	QueryStrategy   string
	DisableCache    *bool
	ServeStale      *bool
	ServeExpiredTTL *uint32
	ClientIP        string
	Tag             string
}

func (o resolverOptions) apply(dst map[string]any, i int) error {
	switch strings.ToLower(o.QueryStrategy) {
	case "":
	case "useip", "useipv4":
		dst["queryStrategy"] = o.QueryStrategy
	default:
		return &dnsIssue{i, "Для queryStrategy поддерживаются UseIP и UseIPv4.", ErrFormat}
	}
	if o.ClientIP != "" {
		return &dnsIssue{i, "Параметр clientIp не поддерживается.", ErrFormat}
	}
	if o.DisableCache != nil {
		dst["disableCache"] = *o.DisableCache
	}
	if o.ServeStale != nil {
		dst["serveStale"] = *o.ServeStale
	}
	if o.ServeExpiredTTL != nil {
		dst["serveExpiredTTL"] = *o.ServeExpiredTTL
	}
	return nil
}

// The only allowed non-literal mapping is an explicit category sink.
// Convert it to Xray's NXDOMAIN, never to an address on the client/router.
// Names refer only to a local geosite.dat, never to third-party files.
func categorySink(name string, values []string) bool {
	if !strings.HasPrefix(name, "geosite:") || len(name) <= 8 || len(name) > 135 || len(values) == 0 || len(values) > 2 {
		return false
	}
	for i, part := range strings.Split(name[8:], "@") {
		if i != 0 {
			part = strings.TrimPrefix(part, "!")
		}
		if part == "" || part == "." || strings.Contains(part, "..") {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
				return false
			}
		}
	}
	for _, v := range values {
		addr, err := netip.ParseAddr(v)
		if err != nil || addr.Zone() != "" || !addr.IsLoopback() {
			return false
		}
	}
	return true
}

// BlockedHostGroups extracts only validated category sinks. It never
// contacts DNS servers or forwards provider host overrides to a new policy.
func BlockedHostGroups(raw map[string]json.RawMessage) ([]string, error) {
	hosts, e := resolverHosts(raw)
	if e != nil {
		return nil, e
	}
	var out []string
	for h, v := range hosts {
		if len(v) == 1 && v[0] == "#3" {
			out = append(out, h)
		}
	}
	return out, nil
}

func resolverHosts(raw map[string]json.RawMessage) (map[string][]string, error) {
	bad := &dnsIssue{0, "В hosts неверный формат записи или повтор имени.", ErrAddress}
	if len(raw) > 128 {
		return nil, &dnsIssue{0, "В hosts больше 128 записей.", ErrFormat}
	}
	hosts := make(map[string][]string, len(raw))
	for label, value := range raw {
		key := strings.ToLower(label)
		h := strings.TrimPrefix(key, "full:")
		if len(hosts[h]) != 0 {
			return nil, bad
		}
		var values []string
		var one string
		if json.Unmarshal(value, &one) == nil {
			values = []string{one}
		} else if json.Unmarshal(value, &values) != nil || len(values) == 0 || len(values) > 16 {
			return nil, bad
		}
		if categorySink(key, values) {
			hosts[key] = []string{"#3"}
			continue
		}
		if strings.HasPrefix(key, "geosite:") {
			return nil, &dnsIssue{0, "В hosts для категории geosite поддерживается только блокировка через loopback.", ErrAddress}
		}
		if !validHost(h) {
			return nil, &dnsIssue{0, "В hosts требуется точное имя или публичный IP.", ErrAddress}
		}
		for _, v := range values {
			ip, e := netip.ParseAddr(v)
			if e != nil || !public(ip) {
				return nil, &dnsIssue{0, "В hosts для точного имени нужен публичный IP.", ErrAddress}
			}
		}
		hosts[h] = values
	}
	return hosts, nil
}

type resolverServer struct {
	resolverOptions
	Address                                        string
	Port                                           serverPort
	Domains, ExpectedIPs, ExpectIPs, UnexpectedIPs []string
	SkipFallback, FinalQuery                       bool
	TimeoutMs                                      uint64
}

func resolverIPList(values []string) bool {
	if len(values) > 128 {
		return false
	}
	for _, v := range values {
		if v == "*" {
			continue
		}
		if _, e := netip.ParseAddr(v); e == nil {
			continue
		}
		if _, e := netip.ParsePrefix(v); e == nil {
			continue
		}
		// Native GeoIP lists are checked against the local database by probe.
		if strings.HasPrefix(v, "geoip:") && len(v) > 6 && len(v) <= 128 && !strings.ContainsAny(v[6:], "/\\:") {
			continue
		}
		return false
	}
	return true
}

func (s resolverServer) build(i int) (map[string]any, string, error) {
	fail := func(why string, cause error) (map[string]any, string, error) {
		return nil, "", &dnsIssue{i, why, cause}
	}
	if len(s.Domains) > 256 {
		return fail("Слишком много доменных условий.", ErrFormat)
	}
	for _, v := range s.Domains {
		if strings.TrimSpace(v) == "" || len(v) > 1024 || strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "ext:") {
			return fail("Некорректное условие domains.", ErrFormat)
		}
	}
	dest := map[string]any{"address": s.Address, "domains": s.Domains}
	if err := s.apply(dest, i); err != nil {
		return nil, "", err
	}
	if s.SkipFallback {
		if len(s.Domains) == 0 {
			return fail("Для skipFallback нужны доменные условия.", ErrFormat)
		}
		dest["skipFallback"] = true
	}
	if s.FinalQuery {
		dest["finalQuery"] = true
	}
	if s.TimeoutMs > 15000 {
		return fail("Таймаут DNS больше 15 секунд.", ErrFormat)
	}
	if s.TimeoutMs != 0 {
		dest["timeoutMs"] = s.TimeoutMs
	}
	if len(s.ExpectIPs) > 0 && len(s.ExpectedIPs) > 0 {
		return fail("Одновременно заданы expectIPs и expectedIPs.", ErrFormat)
	}
	if len(s.ExpectedIPs) == 0 {
		s.ExpectedIPs = s.ExpectIPs
	}
	if !resolverIPList(s.ExpectedIPs) || !resolverIPList(s.UnexpectedIPs) {
		return fail("Не поддерживается условие отбора IP-адресов.", ErrFormat)
	}
	if len(s.ExpectedIPs) > 0 {
		dest["expectedIPs"] = s.ExpectedIPs
	}
	if len(s.UnexpectedIPs) > 0 {
		dest["unexpectedIPs"] = s.UnexpectedIPs
	}
	if ip, e := netip.ParseAddr(s.Address); e == nil {
		if !public(ip) {
			return fail("Локальный или служебный адрес DNS запрещён.", ErrAddress)
		}
		if s.Port != 0 && s.Port != 53 {
			return fail("Для IP-адреса DNS нужен порт 53.", ErrFormat)
		}
		return dest, "", nil
	}
	u, e := url.Parse(s.Address)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !validHost(u.Hostname()) || strings.HasSuffix(u.Host, ":") {
		return fail("Нужен публичный IP или адрес DNS по HTTPS.", ErrAddress)
	}
	if s.Port != 0 && s.Port != 443 || u.Port() != "" && u.Port() != "443" {
		return fail("Для DNS по HTTPS нужен порт 443.", ErrFormat)
	}
	if _, e := netip.ParseAddr(u.Hostname()); e == nil {
		return dest, "", nil
	}
	return dest, strings.ToLower(u.Hostname()), nil
}

// Validate the full plan before attempting a lookup. Do not fetch any
// resolver hosts already pinned by an exact public hosts entry.
func NativeDNS(ctx context.Context, raw []byte) (map[string]any, error) {
	var cfg struct {
		DNS struct {
			resolverOptions
			Servers                                                                      []json.RawMessage
			Hosts                                                                        map[string]json.RawMessage
			DisableFallback, DisableFallbackIfMatch, EnableParallelQuery, UseSystemHosts bool
			Script                                                                       string
		}
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return nil, &dnsIssue{0, "Не удалось прочитать раздел dns.", ErrFormat}
	}
	d := cfg.DNS
	if d.Script != "" || d.UseSystemHosts {
		return nil, &dnsIssue{0, "Скрипты и системный hosts роутера использовать нельзя.", ErrFormat}
	}
	if len(d.Servers) > 8 {
		return nil, &dnsIssue{0, "Поддерживается до восьми серверов.", ErrFormat}
	}
	hosts, err := resolverHosts(d.Hosts)
	if err != nil {
		return nil, err
	}
	plan := map[string]any{}
	if err := d.apply(plan, 0); err != nil {
		return nil, err
	}
	if d.DisableFallback {
		plan["disableFallback"] = true
	}
	if d.DisableFallbackIfMatch {
		plan["disableFallbackIfMatch"] = true
	}
	if d.EnableParallelQuery {
		plan["enableParallelQuery"] = true
	}
	if len(d.Servers) == 0 {
		if len(plan) != 0 || len(hosts) > 0 || d.Tag != "" {
			return nil, &dnsIssue{0, "Нет списка серверов dns.servers.", ErrFormat}
		}
		return nil, nil
	}
	servers := make([]any, 0, len(d.Servers))
	var lookups []string
	var tags map[string]bool
	allowTag := func(tag string) bool {
		if tag == "" {
			return true
		}
		if len(tag) > 80 || strings.TrimSpace(tag) != tag || strings.ContainsAny(tag, "\r\n\x00") {
			return false
		}
		if tags == nil {
			tags = make(map[string]bool)
			var doc struct {
				Routing struct {
					Rules []struct{ InboundTag []string }
				}
			}
			if json.Unmarshal(raw, &doc) != nil {
				return false
			}
			for _, rule := range doc.Routing.Rules {
				for _, name := range rule.InboundTag {
					tags[name] = true
				}
			}
		}
		return tags[tag]
	}
	if !allowTag(d.Tag) {
		return nil, &dnsIssue{0, "Метка tag не связана с правилом DNS.", ErrFormat}
	}
	if d.Tag != "" {
		plan["tag"] = d.Tag
	}
	for i, b := range d.Servers {
		var item resolverServer
		if json.Unmarshal(b, &item.Address) != nil && json.Unmarshal(b, &item) != nil {
			return nil, &dnsIssue{i + 1, "Проверьте формат адреса, порта и условий.", ErrFormat}
		}
		server, lookup, err := item.build(i + 1)
		if err != nil {
			return nil, err
		}
		if item.Tag != "" {
			if !allowTag(item.Tag) {
				return nil, &dnsIssue{i + 1, "Метка tag не связана с правилом DNS.", ErrFormat}
			}
			server["tag"] = item.Tag
		}
		servers = append(servers, server)
		if lookup != "" {
			lookups = append(lookups, lookup)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for _, host := range lookups {
		if len(hosts[host]) != 0 {
			continue
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, ErrNetwork
		}
		for _, ip := range ips {
			if !public(ip) {
				return nil, &dnsIssue{0, "Имя сервера DNS указывает на непубличный адрес.", ErrAddress}
			}
			hosts[host] = append(hosts[host], ip.String())
		}
	}
	plan["servers"], plan["hosts"] = servers, hosts
	return plan, nil
}
