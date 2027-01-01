package subs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestXrayGRPCBindingIsCatalogOnly(t *testing.T) {
	raw := strings.Replace(nativeExample, `"network":"tcp"`, `"network":"grpc","grpcSettings":{"serviceName":"svc","authority":"private.invalid","multiMode":true}`, 1)
	s, err := Parse([]byte(raw))
	if err != nil || len(s.Nodes) != 1 || len(s.GRPCBindings) != 1 {
		t.Fatal("expected a bound native gRPC exit", err)
	}
	dir := t.TempDir()
	name := s.Nodes[0].Name
	binding := s.GRPCBindings[name]
	if binding == "" || s.Stage(dir) != nil {
		t.Fatal("cannot stage gRPC fixture")
	}
	wire, err := os.ReadFile(filepath.Join(dir, s.Provider, "sub_main.yaml"))
	if err != nil || !bytes.Contains(wire, []byte(`"grpc-service-name":"svc"`)) {
		t.Fatal("provider lost the supported service name", err)
	}
	for _, field := range []string{"private.invalid", "authority", "multiMode", "Binding", binding} {
		if bytes.Contains(wire, []byte(field)) {
			t.Fatal("native-only metadata leaked into Mihomo provider")
		}
	}
	s.GRPCBindings[name] = "bad"
	if got, err := s.ProviderNodes(dir); !errors.Is(err, ErrFormat) || got != nil {
		t.Fatal("accepted a damaged binding")
	}
}

func TestXrayGRPCDefaultsAndFlatFormats(t *testing.T) {
	xray := strings.Replace(nativeExample, `"network":"tcp"`, `"network":"grpc","grpcSettings":{"serviceName":"svc"}`, 1)
	explicit := strings.Replace(xray, `"serviceName":"svc"`, `"serviceName":"svc","authority":"","multiMode":false`, 1)
	s, err := Parse([]byte("[" + xray + "," + explicit + "]"))
	if err != nil || len(s.Nodes) != 1 || len(s.Profiles) != 2 || len(s.GRPCBindings) != 1 {
		t.Fatal("equivalent gRPC defaults did not share an exit", err)
	}
	for _, raw := range []string{
		"vless://11111111-2222-4333-8444-555555555555@one.invalid:443?security=tls&type=grpc&serviceName=svc",
		"proxies:\n - {name: test, type: vless, server: one.invalid, port: 443, uuid: 11111111-2222-4333-8444-555555555555, network: grpc, tls: true, grpc-opts: {grpc-service-name: svc, binding: ignored}}",
	} {
		flat, err := Parse([]byte(raw))
		if err != nil || len(flat.Nodes) != 1 || len(flat.GRPCBindings) != 0 || flat.Nodes[0].GRPC == nil ||
			flat.Nodes[0].GRPC.Binding != "" || flat.Nodes[0].GRPC.Service != "svc" {
			t.Fatal("flat gRPC imports must retain the old format", err)
		}
	}
}
