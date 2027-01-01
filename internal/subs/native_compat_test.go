package subs

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNativeNeutralOptions(t *testing.T) {
	raw := strings.NewReplacer(
		`"mux":{"enabled":true,"concurrency":4}`, `"mux":null`,
		`"network":"tcp"`, `"network":"tcp","realitySettings":null,"wsSettings":null,"grpcSettings":null,"sockopt":null`,
		`"enableSessionResumption":true`, `"allowInsecure":false,"enableSessionResumption":true`,
	).Replace(nativeExample)
	s, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	exits, err := s.Profiles[0].NativeExits(s.Nodes)
	if err != nil || len(exits) != 1 || !exits[0].Node.TLS {
		t.Fatalf("expected one TLS exit, got %d: %v", len(exits), err)
	}
	cfg, err := json.Marshal(exits[0].Config(s.Nodes[0], "pinned"))
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"allowInsecure", "mux", "sockopt", "realitySettings", "wsSettings", "grpcSettings"} {
		if strings.Contains(string(cfg), field) {
			t.Errorf("forwarded %s", field)
		}
	}
	for _, part := range []string{`"security":"tls"`, `"serverName":"one.invalid"`, `"enableSessionResumption":true`} {
		if !strings.Contains(string(cfg), part) {
			t.Errorf("lost %s", part)
		}
	}
}

func TestNativeNeutralWS(t *testing.T) {
	raw := strings.NewReplacer(
		`"network":"tcp"`, `"network":"ws","wsSettings":{"path":"/ws"},"rawSettings":null,"tcpSettings":null`,
		`"security":"tls","tlsSettings":{"serverName":"one.invalid","enableSessionResumption":true}`, `"security":"none","tlsSettings":null`,
	).Replace(nativeExample)
	s, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	exits, err := s.Profiles[0].NativeExits(s.Nodes)
	if err != nil || len(exits) != 1 {
		t.Fatalf("expected one WS exit, got %d: %v", len(exits), err)
	}
	cfg, err := json.Marshal(exits[0].Config(s.Nodes[0], "pinned"))
	if err != nil || strings.Contains(string(cfg), "null") || !strings.Contains(string(cfg), `"path":"/ws"`) {
		t.Fatalf("incorrect WS options: %s (%v)", cfg, err)
	}
}

func TestNativeRejectTLSOverrides(t *testing.T) {
	for _, value := range []string{
		`true`, `null`, `"false"`, `0`, `{}`, `[]`,
		`true,"allowInsecure":false`, `false,"allowInsecure":true`,
		`false,"allow\u0049nsecure":false`, `false,"AllowInsecure":false`,
	} {
		raw := strings.Replace(nativeExample, `"enableSessionResumption":true`, `"allowInsecure":`+value, 1)
		checkNativeRejected(t, raw)
	}
}

func TestNativeRejectActiveOrUnknownOptions(t *testing.T) {
	for _, part := range []string{
		`"network":"tcp","tcpSettings":null`, `"network":"raw","rawSettings":null`,
		`"network":"ws","wsSettings":null`, `"network":"grpc","grpcSettings":null`,
		`"network":"tcp","sockopt":{}`, `"network":"tcp","unknown":null`,
		`"network":"tcp","grpcSettings":{"unknown":true}`,
	} {
		checkNativeRejected(t, strings.Replace(nativeExample, `"network":"tcp"`, part, 1))
	}
	checkNativeRejected(t, strings.Replace(nativeExample, `"tlsSettings":{"serverName":"one.invalid","enableSessionResumption":true}`, `"tlsSettings":null`, 1))
	checkNativeRejected(t, strings.Replace(nativeExample, `"enableSessionResumption":true`, `"allowInsecure":false,"certificates":[]`, 1))
}

func checkNativeRejected(t *testing.T, raw string) {
	t.Helper()
	s, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if exits, err := s.Profiles[0].NativeExits(s.Nodes); !errors.Is(err, ErrFormat) || len(exits) != 0 {
		t.Errorf("expected no exits and a format error, got %d, %v for %s", len(exits), err, raw)
	}
}
