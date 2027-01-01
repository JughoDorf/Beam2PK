package subs

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

const uuid = "11111111-2222-4333-8444-555555555555"
const uri = "vless://" + uuid + "@unit.invalid:443?security=tls#Test"

func TestFormats(t *testing.T) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding} {
		s, e := Parse([]byte(enc.EncodeToString([]byte(uri + "\n" + uri + "\n" + strings.Replace(uri, "tls", "tls&type=other", 1)))))
		if e != nil || len(s.Profiles) != 1 || s.Skipped != 1 || s.Duplicates != 1 || !s.Nodes[0].UDP {
			t.Fatal("base64", e)
		}
	}
	y, e := Parse([]byte("rules: [bogus]\nproxies:\n - {name: Test, server: unit.invalid, port: 443, type: vless, uuid: " + uuid + "}\n"))
	if e != nil || !y.Nodes[0].UDP {
		t.Fatal("yaml", e)
	}
	const base = `{"remarks":"Multi","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"unit.invalid","port":443,"users":[{"id":"` + uuid + `"}]},{"address":"other.invalid","port":443,"users":[{"id":"` + uuid + `"}]}]}},{"protocol":"freedom"}]}`
	// Matching labels and exits alone do not make two policies identical.
	second := strings.Replace(base, `"outbounds":`, `"dns":{"servers":["1.1.1.1"]},"outbounds":`, 1)
	x, e := Parse([]byte("[" + base + "," + base + "," + second + "]"))
	if e != nil || len(x.Profiles) != 2 || len(x.Nodes) != 2 || x.Duplicates != 1 || x.Skipped != 0 {
		t.Fatalf("json: profiles=%d nodes=%d duplicates=%d skipped=%d err=%v", len(x.Profiles), len(x.Nodes), x.Duplicates, x.Skipped, e)
	}
	if x.Profiles[0].Name == x.Profiles[1].Name || x.Profiles[0].ID == x.Profiles[1].ID || x.Selected != "" || x.Member != 0 {
		t.Fatal("ambiguous or automatically selected profile")
	}
	for i, want := range []string{base, second} {
		p := x.Profiles[i]
		if len(p.Members) != 2 || p.Members[0] != 0 || p.Members[1] != 1 || string(p.XrayJSON) != want {
			t.Fatalf("wrong policy or member order in JSON profile %d", i)
		}
	}
}
func TestProvider(t *testing.T) {
	h := http.Header{}
	h.Set("Profile-Title", "base64:VGVzdA==")
	h.Set("Subscription-Userinfo", "upload=3; download=4; total=180")
	parse := func(code int, body string) (Subscription, error) {
		return readResponse(&http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body))}, Source{}, "unit.invalid")
	}
	s, e := parse(200, uri)
	if e != nil || s.Status() != "unverified" || s.Title != "Test" || s.Used != 7 {
		t.Fatal("metadata", e)
	}
	for _, c := range []struct {
		code int
		data string
		want error
	}{{403, uri, ErrDenied}, {200, uri + "%20HWID%20disabled", ErrDenied}, {200, "<html>", ErrHTML}, {503, uri, ErrNetwork}, {200, base64.StdEncoding.EncodeToString([]byte("device revoked")), ErrDenied}} {
		if _, e := parse(c.code, c.data); !errors.Is(e, c.want) {
			t.Error(c.code, e)
		}
	}
	h.Set("Subscription-Userinfo", "expire=1")
	if _, e := parse(200, uri); e != ErrExpired {
		t.Fatal(e)
	}
}
func TestRefusals(t *testing.T) {
	for _, x := range []struct {
		code   int
		header string
		want   error
	}{
		{401, "", unauthorized}, {403, "", forbidden}, {200, "X-Hwid-Max-Devices-Reached", deviceLimit}, {403, "X-Hwid-Required", deviceNeeded}, {200, "X-Hwid-Not-Supported", unsupported}} {
		h := http.Header{}
		if x.header != "" {
			h.Set(x.header, "true")
		}
		e := refusalHeaders(&http.Response{StatusCode: x.code, Header: h})
		if !errors.Is(e, ErrDenied) || e != x.want {
			t.Fatal(x.code, x.header, e)
		}
	}
	if refusalText("Приложение не поддерживается") != unsupported {
		t.Fatal("notice")
	}
}

func TestNamedAliases(t *testing.T) {
	s, e := Parse([]byte(uri + "\n" + strings.Replace(uri, "#Test", "#Other", 1) + "\n" + uri))
	if e != nil || len(s.Profiles) != 2 || len(s.Nodes) != 1 || s.Duplicates != 1 || s.Profiles[0].Members[0] != s.Profiles[1].Members[0] {
		t.Fatal("named profiles collapsed")
	}
}
func TestExplicitFormat(t *testing.T) {
	for _, base := range []string{"https://unit.invalid/a%2Fb/", "https://unit.invalid/a%2Fb/json"} {
		src := Source{URL: base + "?x=3%2B4", XrayJSON: true}
		u, e := subscriptionURL(src)
		if e != nil || u.String() != "https://unit.invalid/a%2Fb/json?x=3%2B4" {
			t.Fatal("URL changed")
		}
		src.XrayJSON = false
		if u, e = subscriptionURL(src); e != nil || u.String() != src.URL {
			t.Fatal("original format changed")
		}
	}
	_, e := readResponse(&http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(uri))}, Source{XrayJSON: true}, "unit.invalid")
	if e == nil {
		t.Fatal("ignored wrong format")
	}
}
