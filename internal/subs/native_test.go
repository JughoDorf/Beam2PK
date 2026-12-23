package subs

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const nativeExample = `{"remarks":"profile","outbounds":[{"protocol":"vless","tag":"one","settings":{"address":"one.invalid","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"},"mux":{"enabled":true,"concurrency":4},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"one.invalid","enableSessionResumption":true}}}]}`

func TestNativeProfile(t *testing.T) {
	v, err := Parse([]byte(nativeExample))
	if err != nil {
		t.Fatal(err)
	}
	exits, err := v.Profiles[0].NativeExits(v.Nodes)
	if err != nil || len(exits) != 1 {
		t.Fatal(err)
	}
	n := v.Nodes[0]
	n.Host = "8.8.8.8"
	cfg := exits[0].Config(n, "safe")
	b, _ := json.Marshal(cfg)
	for _, part := range []string{"enableSessionResumption", "concurrency", "8.8.8.8", "one.invalid"} {
		if !strings.Contains(string(b), part) {
			t.Fatal(part)
		}
	}
	b, _ = json.Marshal(v)
	if strings.Contains(string(b), "enableSession") || strings.Contains(string(b), "XrayJSON\":\"") {
		t.Fatal("raw document serialized")
	}
	if v.Stage(t.TempDir()) != nil || len(v.Profiles[0].XrayJSON) != 0 {
		t.Fatal("document retained")
	}
}
func TestNativeRejectUnsafe(t *testing.T) {
	for _, part := range []string{`"sockopt":{"dialerProxy":"alt"},`, `"tlsSomething":{},`, `"rawSettings":{"header":{"type":"http"}},`} {
		v, e := Parse([]byte(strings.Replace(nativeExample, `"network"`, part+`"network"`, 1)))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = v.Profiles[0].NativeExits(v.Nodes); e == nil {
			t.Fatal("accepted unsafe transport")
		}
	}
	v, _ := Parse([]byte(nativeExample))
	v.Nodes[0].Name = "changed"
	if _, e := v.Profiles[0].NativeExits(v.Nodes); e == nil {
		t.Fatal("unapproved outbound")
	}
	for _, server := range []string{"127.0.0.1", "https://10.0.0.1/dns-query", "file:///temp"} {
		if _, e := NativeDNS(context.Background(), []byte(`{"dns":{"servers":["`+server+`"]}}`)); e == nil {
			t.Fatal("private DNS accepted")
		}
	}
}
