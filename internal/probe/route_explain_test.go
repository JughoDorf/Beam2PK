package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func explainFixture(in object, rules ...object) object {
	return object{
		"inbounds": []object{in, xInbound(12345, "local-client", nil)},
		"outbounds": []object{
			{"protocol": "vless", "tag": "private-exit-tag", "settings": object{"id": "private-id"}},
			{"protocol": "freedom", "tag": "local"},
			{"protocol": "blackhole", "tag": "deny"},
		},
		"routing": object{"rules": rules, "domainStrategy": "IPIfNonMatch"},
	}
}

func TestExplainXrayActivePolicy(t *testing.T) {
	for _, in := range []object{tunInbound(), transparentXray(TrialPort, "provider")} {
		cfg := explainFixture(in,
			object{"inboundTag": []string{"local-client"}, "domain": []string{"full:unit.invalid"}, "outboundTag": "local"},
			object{"inboundTag": []string{"resolver-1"}, "domain": []string{"full:unit.invalid"}, "outboundTag": "deny"},
			object{"network": "udp", "outboundTag": "deny"},
			object{"port": "53,445-450", "outboundTag": "deny"},
			object{"domain": []string{"full:ads.unit.invalid"}, "outboundTag": "deny", "inboundTag": []string{"phone-tun", "home-tproxy"}},
			object{"domain": []string{"domain:unit.invalid", "domain:private-selector.invalid"}, "port": "80,440-445", "outboundTag": "local"},
			object{"network": "tcp,udp", "outboundTag": "private-exit-tag"},
		)
		ix := indexXrayRoutes(cfg, "")
		cfg["routing"].(object)["rules"].([]object)[5]["outboundTag"] = "deny"
		got := ix.explain(t.Context(), []string{"UNIT.invalid.", "ads.unit.invalid", "www.ads.unit.invalid", "notunit.invalid"})
		cases := []struct {
			path   string
			number int
		}{{"direct", 6}, {"blocked", 5}, {"direct", 6}, {"vpn", 7}}
		for i, want := range cases {
			if got[i].Route != want.path || got[i].Rule != want.number || got[i].Reason == "" {
				t.Fatalf("case %d: %+v", i, got)
			}
		}
		raw, err := json.Marshal(got)
		if err != nil || strings.Contains(string(raw), "private-") || got[0].Host != "unit.invalid" {
			t.Fatal("unexpected response", err)
		}
	}
}

func TestExplainXrayUncertain(t *testing.T) {
	for _, r := range []object{
		{"domain": []string{"regexp:.*"}, "outboundTag": "local"},
		{"domain": []string{"keyword:unit"}, "outboundTag": "local"},
		{"protocol": []string{"tls"}, "outboundTag": "local"},
		{"ip": []string{"geoip:ru"}, "outboundTag": "local"},
		{"domain": []string{"geosite:missing"}, "outboundTag": "deny"},
		{"domain": []string{"geosite:group@attr"}, "outboundTag": "local"},
		{"domain": []string{"domain:unit.invalid"}, "port": "bad", "outboundTag": "local"},
		{"domain": []string{"full:unit.invalid"}, "balancerTag": "group"},
		{"sourcePort": "53", "outboundTag": "local"},
	} {
		ix := indexXrayRoutes(explainFixture(tunInbound(), r, object{"network": "tcp", "outboundTag": "private-exit-tag"}), "")
		got := ix.explain(t.Context(), []string{"unit.invalid"})[0]
		if got.Route != "unknown" || got.Reason == "" || got.Rule != 1 {
			t.Errorf("%v: %+v", r, got)
		}
	}
	in := tunInbound()
	delete(in, "sniffing")
	ix := indexXrayRoutes(explainFixture(in, object{"domain": []string{"domain:unit.invalid"}, "outboundTag": "local"}), "")
	if got := ix.explain(t.Context(), []string{"unit.invalid"})[0]; got.Route != "unknown" {
		t.Fatal(got)
	}
	ix = indexXrayRoutes(explainFixture(in), "")
	if got := ix.explain(t.Context(), []string{"unit.invalid"})[0]; got.Route != "vpn" || got.Rule != 0 {
		t.Fatal(got)
	}
}

func TestExplainMihomoPolicy(t *testing.T) {
	cfg := object{"rules": []string{
		"AND,((SRC-IP-CIDR,127.0.0.1/32),(DOMAIN,unit.invalid)),selected-vless",
		"RULE-SET,ru-ips,DIRECT,no-resolve",
		"DOMAIN-SUFFIX,unit.invalid,DIRECT",
		"MATCH,AUTO_OUT",
	}}
	configureSniffer(cfg)
	got := indexMihomoRoutes(cfg).explain(t.Context(), []string{"unit.invalid", "sub.unit.invalid", "other.invalid"})
	if got[0].Route != "direct" || got[1].Route != "direct" || got[2].Route != "unknown" {
		t.Fatal(got)
	}
	cfg["rules"] = []string{"DOMAIN,unit.invalid,REJECT", "MATCH,AUTO_OUT"}
	got = indexMihomoRoutes(cfg).explain(t.Context(), []string{"unit.invalid", "sub.unit.invalid"})
	if got[0].Route != "blocked" || got[1].Route != "vpn" || !strings.Contains(got[1].Reason, "прямой") {
		t.Fatal(got)
	}
	cfg["rules"] = []string{"RULE-SET,ru-sites,DIRECT", "MATCH,AUTO_OUT"}
	if got = indexMihomoRoutes(cfg).explain(t.Context(), []string{"unit.invalid"}); got[0].Route != "unknown" {
		t.Fatal(got)
	}
}

func TestExplainLimits(t *testing.T) {
	names := make([]string, maxRouteTerms+1)
	for i := range names {
		names[i] = "full:unrelated.invalid"
	}
	names[len(names)-1] = "full:unit.invalid"
	ix := indexXrayRoutes(explainFixture(tunInbound(), object{"domain": names, "outboundTag": "local"}), "")
	if cap(ix.terms) > maxRouteTerms || cap(ix.rules) > maxRouteClauses {
		t.Fatal("unbounded index")
	}
	if got := ix.explain(t.Context(), []string{"unit.invalid"})[0]; got.Route != "unknown" {
		t.Fatal(got)
	}
	done := make(chan struct{})
	s := &localSession{routes: ix, process: &process{done: done}}
	for _, v := range s.ExplainRoutes(t.Context(), []string{"192.0.2.1", "https://secret.invalid/path", "hidden", "bad_name.invalid", ""}) {
		if v.Route != "unknown" || v.Host != "" {
			t.Fatal("invalid input must not be echoed")
		}
	}
	if s.ExplainRoutes(t.Context(), make([]string, 9)) != nil {
		t.Fatal("unbounded request")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if s.ExplainRoutes(ctx, []string{"unit.invalid"}) != nil {
		t.Fatal("cancel ignored")
	}
	close(done)
	if s.ExplainRoutes(t.Context(), []string{"unit.invalid"}) != nil {
		t.Fatal("old session")
	}
}

func TestExplainInboundDifferences(t *testing.T) {
	for _, in := range []object{tunInbound(), transparentXray(TrialPort, "provider")} {
		cfg := explainFixture(in,
			object{"inboundTag": []string{"local-client"}, "domain": []string{"full:auth.unit.invalid"}, "outboundTag": "local"},
			object{"inboundTag": []string{"home-tproxy", "phone-tun"}, "domain": []string{"full:auth.unit.invalid"}, "outboundTag": "deny"},
			object{"ip": []string{"192.0.2.0/24"}, "outboundTag": "local"},
			object{"domain": []string{"domain:unit.invalid"}, "outboundTag": "private-exit-tag"},
			object{"domain": []string{"full:other.invalid"}, "outboundTag": "local"},
		)
		for _, strategy := range []string{"IPIfNonMatch", "AsIs", "IPOnDemand"} {
			cfg["routing"].(object)["domainStrategy"] = strategy
			ix := indexXrayRoutes(cfg, "")
			rows := ix.explain(t.Context(), []string{"auth.unit.invalid", "www.unit.invalid", "other.invalid", "no-rule.invalid"})
			if rows[0].Route != "blocked" || rows[0].Rule != 2 || rows[0].Proxy == nil ||
				rows[0].Proxy.Route != "direct" || rows[0].Proxy.Rule != 1 || rows[0].Proxy.Proxy != nil {
				t.Fatal("inbound tags", rows)
			}
			want := "vpn"
			if strategy == "IPOnDemand" {
				want = "unknown"
			}
			if rows[1].Route != "unknown" || rows[1].Rule != 3 || rows[1].Proxy.Route != want {
				t.Fatal("IP precedence", strategy, rows[1])
			}
			if rows[2].Route != "direct" || rows[2].Rule != 5 || rows[2].EarlierRule != 3 {
				t.Fatal("ambiguous rule number", rows[2])
			}
			if strategy == "AsIs" && rows[3].Proxy.Route != "vpn" ||
				strategy != "AsIs" && rows[3].Proxy.Route != "unknown" {
				t.Fatal("IP fallback", strategy, rows[3].Proxy)
			}
		}
	}
	cfg := object{"mixed-port": 9876, "rules": []string{
		"AND,((SRC-IP-CIDR,127.0.0.1/32),(DOMAIN,health.invalid)),selected-vless",
		"DOMAIN,health.invalid,DIRECT", "MATCH,AUTO_OUT",
	}}
	configureSniffer(cfg)
	rows := indexMihomoRoutes(cfg).explain(t.Context(), []string{"health.invalid", "other.invalid"})
	if rows[0].Route != "direct" || rows[0].Proxy == nil || rows[0].Proxy.Route != "vpn" ||
		rows[0].Proxy.Rule != 1 || rows[1].Proxy.Rule != 3 || !strings.Contains(rows[1].Proxy.Reason, "прямой") {
		t.Fatal("loopback pin affected client policy", rows)
	}
}

func TestExplainAvoidsGeoForLiteralMatch(t *testing.T) {
	ix := indexXrayRoutes(explainFixture(tunInbound(),
		object{"domain": []string{"geosite:large", "full:example.org"}, "outboundTag": "deny"}), "")
	keys := map[uint64]bool{ix.key(keyFull, "example.org"): true}
	row := ix.project(0, keys, func(uint64) (geoOutcome, bool) {
		t.Fatal("unexpected drive access")
		return geoOutcome{}, false
	}, namedLAN, false)
	if row.Route != "blocked" || row.Rule != 1 {
		t.Fatal(row)
	}
}

func TestExplainQUICWithName(t *testing.T) {
	for _, in := range []object{tunInbound(), transparentXray(TrialPort, "provider")} {
		cfg := explainFixture(in,
			object{"network": "udp", "domain": []string{"full:stop.unit.invalid"}, "outboundTag": "deny"},
			object{"network": "udp", "domain": []string{"domain:unit.invalid"}, "outboundTag": "local"},
			object{"network": "tcp", "outboundTag": "private-exit-tag"},
			object{"network": "udp", "outboundTag": "private-exit-tag"})
		rows := indexXrayRoutes(cfg, "").explain(t.Context(), []string{"stop.unit.invalid", "media.unit.invalid", "other.invalid"})
		for i, route := range []string{"blocked", "direct", "vpn"} {
			r := rows[i]
			if r.QUIC == nil || r.QUIC.Route != route || r.Route != "vpn" || r.UDPNoName.Route != "vpn" || r.Proxy.Route != "vpn" || probePermission(r.Host, rows) != "" {
				t.Fatal("mixed TCP/UDP name, inbound, or permission", r, r.QUIC)
			}
		}
		in["sniffing"].(object)["destOverride"] = []string{"http", "tls"}
		row := indexXrayRoutes(cfg, "").explain(t.Context(), []string{"media.unit.invalid"})[0]
		if row.QUIC.Route != "unknown" || !strings.Contains(row.QUIC.Reason, "QUIC") || row.Route != "vpn" {
			t.Fatal("assumed QUIC name recognition", row)
		}
	}
	cfg := object{"mixed-port": 9876, "rules": []string{"DOMAIN-SUFFIX,unit.invalid,DIRECT", "MATCH,PROXY"}}
	configureSniffer(cfg)
	row := indexMihomoRoutes(cfg).explain(t.Context(), []string{"media.unit.invalid"})[0]
	if row.QUIC == nil || row.QUIC.Route != "direct" || row.UDPNoName.Route != "vpn" {
		t.Fatal("Mihomo lost the distinction between domain and IP", row.QUIC)
	}
	delete(cfg["sniffer"].(object)["sniff"].(object), "QUIC")
	row = indexMihomoRoutes(cfg).explain(t.Context(), []string{"media.unit.invalid"})[0]
	if row.QUIC.Route != "unknown" || row.Route != "direct" {
		t.Fatal("assumed QUIC support in TLS-only config", row.QUIC)
	}
}

func TestExplainQUICBudget(t *testing.T) {
	names := make([]string, maxUDPTerms+1)
	for i := range names {
		names[i] = "full:other.invalid"
	}
	names[maxUDPTerms] = "full:unit.invalid"
	ix := indexXrayRoutes(explainFixture(tunInbound(),
		object{"network": "udp", "domain": names, "outboundTag": "deny"},
		object{"domain": []string{"full:unit.invalid"}, "outboundTag": "local"}), "")
	r := ix.explain(t.Context(), []string{"unit.invalid"})[0]
	if len(ix.terms) != 1 || cap(ix.udpTerms) > maxUDPTerms || r.QUIC.Route != "unknown" || r.Route != "direct" || r.Proxy.Route != "direct" {
		t.Fatal("UDP-only limit must not change TCP", r, r.QUIC)
	}
}

func TestExplainLANWithoutName(t *testing.T) {
	for _, in := range []object{tunInbound(), transparentXray(TrialPort, "provider")} {
		cfg := explainFixture(in,
			object{"inboundTag": []string{"local-client"}, "outboundTag": "local"},
			object{"inboundTag": []string{"resolver-1"}, "outboundTag": "deny"},
			object{"domain": []string{"full:stop.unit.invalid"}, "outboundTag": "deny"},
			object{"domain": []string{"domain:unit.invalid"}, "outboundTag": "local"},
			object{"port": "53,444-500", "network": "udp", "outboundTag": "local"},
			object{"network": "tcp", "port": "443", "outboundTag": "private-exit-tag"},
			object{"network": "udp", "port": "440-445", "outboundTag": "deny"},
		)
		rows := indexXrayRoutes(cfg, "").explain(t.Context(), []string{"stop.unit.invalid", "app.unit.invalid"})
		if rows[0].Route != "blocked" || rows[1].Route != "direct" || rows[1].Proxy == nil || rows[1].Proxy.Rule != 1 {
			t.Fatal("named policy changed", rows)
		}
		if probePermission(rows[0].Host, rows) != "blocked" || probePermission(rows[1].Host, rows) != "" {
			t.Fatal("no-name predictions changed the permission for a named probe")
		}
		for _, row := range rows {
			tcp, udp := row.TCPNoName, row.UDPNoName
			if tcp == nil || tcp.Route != "vpn" || tcp.Rule != 6 || !strings.Contains(tcp.Reason, "TCP/443") ||
				udp == nil || udp.Route != "blocked" || udp.Rule != 7 || !strings.Contains(udp.Reason, "UDP/443") {
				t.Fatal("unnamed traffic must use the original LAN protocol and rule order", row, tcp, udp)
			}
		}
		data, err := json.Marshal(rows)
		if err != nil || strings.Contains(string(data), "private-") || strings.Contains(string(data), "resolver-") ||
			strings.Count(string(data), `"tcpNoName":`) != 2 || strings.Count(string(data), `"udpNoName":`) != 2 {
			t.Fatal("unexpected route wire format", err)
		}
	}
}

func TestExplainLANWithoutNameKeepsUncertainty(t *testing.T) {
	for _, rule := range []object{
		{"ip": []string{"geoip:ru"}, "outboundTag": "local"},
		{"protocol": []string{"quic"}, "outboundTag": "deny"},
		{"port": "bad", "outboundTag": "local"},
		{"balancerTag": "unresolved", "network": "udp"},
	} {
		ix := indexXrayRoutes(explainFixture(tunInbound(),
			object{"domain": []string{"geosite:missing"}, "outboundTag": "deny"},
			rule, object{"network": "tcp,udp", "outboundTag": "private-exit-tag"}), "")
		row := ix.explain(t.Context(), []string{"unit.invalid"})[0]
		if row.Route != "unknown" || row.Rule != 1 || row.UDPNoName == nil ||
			row.UDPNoName.Route != "unknown" || row.UDPNoName.Rule != 2 || row.UDPNoName.safeAlternatives {
			t.Fatal(rule, row, row.UDPNoName)
		}
	}
	ix := indexXrayRoutes(explainFixture(tunInbound(),
		object{"network": "udp", "domain": make([]string, maxRouteTerms+1), "outboundTag": "local"},
		object{"domain": []string{"full:unit.invalid"}, "outboundTag": "deny"}), "")
	row := ix.explain(t.Context(), []string{"unit.invalid"})[0]
	if row.Rule != 2 || row.Route != "blocked" || len(ix.terms) != 1 ||
		row.TCPNoName == nil || row.TCPNoName.Route != "vpn" || row.TCPNoName.Rule != 0 ||
		row.UDPNoName == nil || row.UDPNoName.Route != "vpn" || row.UDPNoName.Rule != 0 {
		t.Fatal("UDP names must not exhaust the TCP index", row)
	}
	for _, invalid := range []RouteExplanation{
		ix.explain(t.Context(), []string{"invalid/host"})[0],
		(*routeIndex)(nil).explain(t.Context(), []string{"unit.invalid"})[0],
	} {
		if invalid.TCPNoName != nil || invalid.UDPNoName != nil {
			t.Fatal("prediction without a valid request or index", invalid)
		}
	}
}

func TestExplainMihomoLANWithoutName(t *testing.T) {
	cfg := object{"mixed-port": 9876, "rules": []string{
		"DOMAIN-SUFFIX,unit.invalid,REJECT",
		"RULE-SET,ru-sites,DIRECT",
		"MATCH,AUTO_OUT",
	}}
	configureSniffer(cfg)
	row := indexMihomoRoutes(cfg).explain(t.Context(), []string{"unit.invalid"})[0]
	if row.Route != "blocked" || row.Proxy == nil || row.Proxy.Route != "blocked" {
		t.Fatal("changed named path", row)
	}
	for _, view := range []*RouteExplanation{row.TCPNoName, row.UDPNoName} {
		if view == nil || view.Route != "vpn" || view.Rule != 3 || !strings.Contains(view.Reason, "прямой") {
			t.Fatal("lost fallback", view)
		}
	}
	cfg["rules"].([]string)[1] = "RULE-SET,ru-ips,DIRECT,no-resolve"
	row = indexMihomoRoutes(cfg).explain(t.Context(), []string{"unit.invalid"})[0]
	for _, view := range []*RouteExplanation{row.TCPNoName, row.UDPNoName} {
		if view == nil || view.Route != "unknown" || view.Rule != 2 || !strings.Contains(view.Reason, "IP") {
			t.Fatal("IP not known", view)
		}
	}
}

func TestExplainLocalGeo(t *testing.T) {
	field := func(tag byte, b []byte) []byte {
		return append(binary.AppendUvarint([]byte{tag}, uint64(len(b))), b...)
	}
	entry := func(kind byte, s string) []byte { return field(18, append([]byte{8, kind}, field(18, []byte(s))...)) }
	category := func(name string, entries ...[]byte) []byte {
		b := field(10, []byte(name))
		for _, e := range entries {
			b = append(b, e...)
		}
		return field(10, b)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "geosite.dat")
	first := category("UNUSED", make([]byte, 8000))
	data := append(first, category("LOCAL", entry(2, "res.invalid"), entry(3, "unit.invalid"))...)
	data = append(data, category("ADS", entry(1, ".*"), entry(3, "ads.invalid"))...)
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := explainFixture(tunInbound(),
		object{"domain": []string{"geosite:local"}, "outboundTag": "local"},
		object{"domain": []string{"geosite:ads"}, "outboundTag": "deny"},
		object{"network": "tcp", "outboundTag": "private-exit-tag"},
	)
	ix := indexXrayRoutes(cfg, dir)
	got := ix.explain(t.Context(), []string{"res.invalid", "www.res.invalid", "unit.invalid", "www.unit.invalid", "ads.invalid", "other.invalid"})
	for i, want := range []string{"direct", "direct", "direct", "unknown", "blocked", "unknown"} {
		if got[i].Route != want {
			t.Fatalf("%d: %+v", i, got)
		}
	}
	if err := os.WriteFile(file, data[:len(first)+4], 0600); err != nil {
		t.Fatal(err)
	}
	for _, idx := range []*routeIndex{ix, indexXrayRoutes(cfg, dir)} {
		if got := idx.explain(t.Context(), []string{"res.invalid"})[0]; got.Route != "unknown" {
			t.Fatal("stale or truncated geosite", got)
		}
	}
}

// Optional fixture: evaluate only the named categories in an offline pair,
// never treating a membership result as a complete profile or live path.
func TestOfflineChatGroups(t *testing.T) {
	dir := os.Getenv("BEAM2PK_TEST_GEODIR")
	if dir == "" {
		t.Skip("requires a local GeoSite fixture")
	}
	hostnames := []string{"desktop.chat.openai.com", "chatgpt.com", "auth.openai.com", "ws.chatgpt.com", "cdn.oaistatic.com", "files.oaiusercontent.com"}
	for _, name := range []string{"private", "win-spy", "torrent", "whitelist", "twitch-ads"} {
		cfg := explainFixture(transparentXray(TrialPort, "provider"),
			object{"domain": []string{"geosite:" + name}, "outboundTag": "local"},
			object{"network": "tcp,udp", "outboundTag": "private-exit-tag"})
		hits, unknown := 0, 0
		rows := indexXrayRoutes(cfg, dir).explain(t.Context(), hostnames)
		if len(rows) != len(hostnames) {
			t.Fatal("missing results")
		}
		for _, row := range rows {
			switch row.Route {
			case "direct":
				hits++
			case "unknown":
				unknown++
			case "vpn":
			default:
				t.Fatal("unexpected mapping")
			}
		}
		t.Logf("Offline category %s, names %d, matches %d, indeterminate %d", name, len(rows), hits, unknown)
	}
}
