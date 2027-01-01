package subs

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const yamlBase = "type: vless, server: one.invalid, uuid: " + uuid

func TestSubscriptionVariants(t *testing.T) {
	const grpc = "VLESS://" + uuid + "@unit.invalid:443?Type=gRPC&Security=TLS&serverName=g.invalid&fingerprint=chrome&ServiceName=Svc%2FCase#GRPC"
	list, err := json.Marshal([]string{uri, grpc, grpc, "ss://unsupported"})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{list, []byte(base64.RawURLEncoding.EncodeToString(list))} {
		s, err := Parse(raw)
		if err != nil || s.Format != "VLESS JSON" || len(s.Profiles) != 2 || s.Duplicates != 1 || s.Skipped != 1 {
			t.Fatal("array", err)
		}
		n := s.Nodes[1]
		if n.GRPC == nil || n.GRPC.Service != "Svc/Case" || n.SNI != "g.invalid" || n.Fingerprint != "chrome" || !n.TLS || len(s.Profiles[1].XrayJSON) != 0 {
			t.Fatal("wrong gRPC or TLS metadata")
		}
	}
	for _, cfg := range []string{
		"proxies:\n  - {" + yamlBase + ", port: '443', tls: true, sni: g.invalid}",
		"proxies:\n  - {" + yamlBase + ", port: 443, tls: true, servername: g.invalid}",
	} {
		s, err := Parse([]byte(cfg))
		if err != nil || s.Nodes[0].SNI != "g.invalid" {
			t.Fatal("SNI lost", err)
		}
	}
	quoted := strings.Replace(nativeExample, `"remarks":"profile"`, `"remarks":"proxies"`, 1)
	if s, err := Parse([]byte(quoted)); err != nil || s.Format != "Xray JSON" {
		t.Fatal("bad dispatch", err)
	}
	for _, bad := range []string{
		"proxies:\n - {" + yamlBase + ", port: 443, tls: true, sni: a.invalid, servername: b.invalid}",
		"proxies:\n - {" + yamlBase + ", port: 443, encryption: unknown}",
		"[" + nativeExample + `,"` + uri + `"]`, `["` + uri + `",` + nativeExample + "]", string(list) + "[]",
	} {
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrFormat) {
			t.Fatal("mixed/ambiguous representation", err)
		}
	}
	for _, bad := range []string{"security=none&SECURITY=tls", "security=tls&sni=a.invalid&serverName=b.invalid", "type=ws&Type=grpc", "security=none&publicKey=bad", "type=ws&host=a.invalid&Host=b.invalid"} {
		if _, err := Parse([]byte(strings.Replace(uri, "security=tls", bad, 1))); !errors.Is(err, ErrFormat) {
			t.Fatal("conflicting field accepted", err)
		}
	}
}

func TestProviderMetadataVariants(t *testing.T) {
	h := http.Header{}
	h.Set("Profile-Title", " Base64: "+base64.RawURLEncoding.EncodeToString([]byte("Профили 🌍"))+" ")
	h.Set("Profile-Update-Interval", " 6 ")
	h.Add("Subscription-Userinfo", "upload=120; download=260")
	h.Add("Subscription-Userinfo", "total=4096")
	fetch := func(data string) (Subscription, error) {
		return readResponse(&http.Response{Header: h, StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, Source{}, "unit.invalid")
	}
	s, err := fetch(uri)
	if err != nil || s.Title != "Профили 🌍" || s.Interval != 6 || s.Used != 380 || s.Total != 4096 {
		t.Fatal("missing response metadata", err)
	}
	h.Set("Profile-Title", "base64:VGVzdA==broken")
	if s, err := fetch(uri); err != nil || s.Title != "unit.invalid" {
		t.Fatal("partial title leaked", err)
	}
	if _, err := fetch(base64.RawStdEncoding.EncodeToString([]byte(" <html>"))); !errors.Is(err, ErrHTML) {
		t.Fatal("wrong HTML error", err)
	}
}

func TestImportBounds(t *testing.T) {
	var list strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&list, "%s%d\n", uri, i)
	}
	s, err := Parse([]byte(list.String()))
	if err != nil || len(s.Profiles) != 1000 || len(s.Nodes) != 1 {
		t.Fatal("lost aliases", err)
	}
	list.WriteString(uri + "extra")
	if _, err := Parse([]byte(list.String())); !errors.Is(err, ErrLimit) {
		t.Fatal("profile limit", err)
	}
	users := strings.Repeat(`{"id":"`+uuid+`"},`, 1000) + `{"id":"` + uuid + `"}`
	group := `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"unit.invalid","port":443,"users":[` + users + `]}]}}]}`
	if _, err := Parse([]byte(group)); !errors.Is(err, ErrLimit) {
		t.Fatal("group limit", err)
	}
}

func FuzzSubscriptionImport(f *testing.F) {
	for _, seed := range []string{uri, nativeExample, "[" + nativeExample + ",{}]", `["` + uri + `"]`, base64.RawURLEncoding.EncodeToString([]byte(uri)), "proxies:\n - {" + yamlBase + ", port: 443}", "proxies: &a [*a]", "\ufeff<html>"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		s, err := Parse(data)
		if err != nil {
			if len(s.Nodes) != 0 || len(s.Profiles) != 0 {
				t.Fatal("partial result on error")
			}
			return
		}
		if len(s.Nodes) == 0 || len(s.Nodes) > 1000 || len(s.Profiles) == 0 || len(s.Profiles) > 1000 || s.Selected != "" || s.Member != 0 {
			t.Fatal("invalid catalog")
		}
		for _, p := range s.Profiles {
			if len(p.Members) == 0 || (s.Format == "Xray JSON") != json.Valid(p.XrayJSON) {
				t.Fatal("bad profile")
			}
			for _, i := range p.Members {
				if i < 0 || i >= len(s.Nodes) {
					t.Fatal("member out of range")
				}
			}
		}
	})
}

func TestMixedMihomo(t *testing.T) {
	raw := "port: 7890\ndns: {enable: true}\nproxies:\n" +
		"  - {name: other, type: ss, port: [1,2]}\n" +
		"  - {name: broken, " + yamlBase + ", port: five}\n" +
		"  - {name: TLS, " + yamlBase + ", port: '443', tls: true, network: ws, ws-opts: {path: /a, headers: {host: ws.invalid}}}\n" +
		"  - {name: Plain, " + yamlBase + ", port: 8080, udp: false}\n" +
		"rules: [MATCH, DIRECT]\n"
	for _, body := range []string{raw, base64.RawStdEncoding.EncodeToString([]byte(raw))} {
		s, err := Parse([]byte(body))
		if err != nil || len(s.Profiles) != 2 || len(s.Nodes) != 2 || s.Skipped != 2 || s.Format != "Mihomo YAML" {
			t.Fatalf("mixed YAML: %v, profiles %d, skipped %d", err, len(s.Profiles), s.Skipped)
		}
		if n := s.Nodes[0]; n.Port != 443 || !n.TLS || !n.UDP || n.WS == nil || n.WS.Headers["Host"] != "ws.invalid" || s.Nodes[1].UDP {
			t.Fatal("lost typed transport settings")
		}
	}
}

func TestMixedXray(t *testing.T) {
	bad := strings.Replace(nativeExample, `"port":443`, `"port":[]`, 1)
	other := strings.ReplaceAll(strings.Replace(nativeExample, `"port":443`, `"port":"8443"`, 1), "one.invalid", "two.invalid")
	for _, raw := range []string{"[" + bad + "," + nativeExample + "," + other + "]", "[" + nativeExample + "," + bad + "," + other + "]"} {
		s, err := Parse([]byte(raw))
		if err != nil || len(s.Profiles) != 2 || s.Skipped != 1 || len(s.Nodes) != 2 || s.Nodes[1].Port != 8443 {
			t.Fatalf("mixed JSON: %v, profiles %d, skipped %d", err, len(s.Profiles), s.Skipped)
		}
		for i, p := range s.Profiles {
			exits, err := p.NativeExits(s.Nodes)
			if err != nil || len(exits) != 1 || exits[0].Node.Port != s.Nodes[i].Port {
				t.Fatal("native mapping lost", err)
			}
		}
	}
}

func TestMixedFailClosed(t *testing.T) {
	good := "  - {" + yamlBase + ", port: 443}\n"
	for _, raw := range []string{
		"proxies:\n" + good + "  - {",
		"proxies:\n" + good + "---\nproxies:\n" + good,
		"proxies:\n" + good + "proxies:\n" + good,
		"[" + nativeExample + ", {}",
		"[" + nativeExample + ", {}] trailing",
		"proxies:\n  - {" + yamlBase + ", port: '443.5'}",
	} {
		if s, err := Parse([]byte(raw)); !errors.Is(err, ErrFormat) || len(s.Profiles) > 0 {
			t.Fatal("corrupt subscription partially accepted", err)
		}
	}
}

func BenchmarkSubscription(b *testing.B) {
	var uris, y, x strings.Builder
	y.WriteString("proxies:\n")
	x.WriteByte('[')
	for i := 0; i < 256; i++ {
		addr := fmt.Sprintf("n%d.invalid", i)
		fmt.Fprintf(&uris, "vless://%s@%s:443?security=tls&type=ws&path=%%2Fsvc&host=remote.invalid#test%d\n", uuid, addr, i)
		fmt.Fprintf(&y, "  - {name: test%d, type: vless, server: %s, port: 443, uuid: %s, tls: true}\n", i, addr, uuid)
		if i > 0 {
			x.WriteByte(',')
		}
		x.WriteString(strings.ReplaceAll(nativeExample, "one.invalid", addr))
	}
	x.WriteByte(']')
	b64 := base64.RawURLEncoding.EncodeToString([]byte(uris.String()))
	for _, tc := range []struct{ name, input string }{
		{"URI", uris.String()}, {"Base64", b64[:76] + "\r\n" + b64[76:]}, {"YAML", y.String()}, {"Xray", x.String()},
	} {
		b.Run(tc.name, func(b *testing.B) {
			raw := []byte(tc.input)
			b.ReportAllocs()
			for b.Loop() {
				s, err := Parse(raw)
				if err != nil || len(s.Nodes) != 256 || len(s.Profiles) != 256 {
					b.Fatal("bad catalog", err)
				}
			}
		})
	}
}

func BenchmarkProviderRead(b *testing.B) {
	var uris strings.Builder
	for i := 0; i < 256; i++ {
		fmt.Fprintf(&uris, "vless://%s@n%d.invalid:443?security=tls&type=ws&path=%%2Fsvc&host=remote.invalid#test%d\n", uuid, i, i)
	}
	s, err := Parse([]byte(uris.String()))
	dir := b.TempDir()
	if err != nil || s.Stage(dir) != nil {
		b.Fatal("stage", err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if nodes, err := s.ProviderNodes(dir); err != nil || len(nodes) != 256 {
			b.Fatal("bad nodes", err)
		}
	}
}
