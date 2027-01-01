package subs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestProviderMihomoConfig(t *testing.T) {
	exe := os.Getenv("BEAM2PK_TEST_CORE")
	if exe == "" {
		t.Skip("set BEAM2PK_TEST_CORE to test a file provider")
	}
	dir := t.TempDir()
	s, err := Parse([]byte(uri + "\n" + strings.Replace(uri, "security=tls", "security=tls&type=ws&path=%2Fx&host=remote.invalid", 1)))
	if err != nil || len(s.Nodes) != 2 || s.Stage(dir) != nil {
		t.Fatal("stage", err)
	}
	cfg := "mode: rule\nlog-level: silent\nproxy-providers:\n  local:\n    type: file\n    path: ./" + s.Provider + "/sub_main.yaml\n    health-check: {enable: false}\nproxy-groups:\n  - {name: PROXY, type: select, use: [local]}\nrules: [\"MATCH,PROXY\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-t", "-d", dir)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("file provider test: %v, %s", err, out)
	}
}

func TestProviderCompatibility(t *testing.T) {
	const base = "vless://" + uuid + "@unit.invalid:443?"
	raw := base + "security=tls&fp=chrome&sni=s.invalid&type=ws&path=%2Fa%3Fv%3D2%26n%3D1&host=ws.invalid&alpn=h2,http%2F1.1#ws\n" +
		base + "security=tls&type=grpc&serviceName=test#grpc\n" +
		base + "security=reality&type=tcp&flow=xtls-rprx-vision&pbk=" + strings.Repeat("A", 43) + "&sid=55ff#R"
	s, err := Parse([]byte(raw))
	if err != nil || len(s.Nodes) != 3 {
		t.Fatal(err)
	}
	s.Nodes[0].UDP = false
	s.Nodes[0].Via = &Node{Host: "never-persist.invalid"}
	expected := s.Nodes
	dir := t.TempDir()
	if err := s.Stage(dir); err != nil {
		t.Fatal(err)
	}
	expected[0].Via = nil
	path := filepath.Join(dir, s.Provider, "sub_main.yaml")
	data, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(data, []byte(providerPrefix)) || bytes.Contains(data, []byte("never-persist")) {
		t.Fatal("invalid provider envelope", err)
	}
	// Legacy readers use yaml.v3 and only the original YAML tags.
	type oldNode Node
	var legacy struct{ Proxies []oldNode }
	if err := yaml.Unmarshal(data, &legacy); err != nil || len(legacy.Proxies) != len(expected) {
		t.Fatal("not compatible with previous YAML reader", err)
	}
	for i, old := range legacy.Proxies {
		if !reflect.DeepEqual(Node(old), expected[i]) {
			t.Fatalf("changed YAML fields in record %d", i)
		}
	}
	if reimport, err := Parse(data); err != nil || len(reimport.Profiles) != len(expected) {
		t.Fatal("invalid Mihomo subscription", err)
	}
	block, err := yaml.Marshal(map[string][]Node{"proxies": expected})
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range [][]byte{data, block} {
		if err := os.WriteFile(path, file, 0600); err != nil {
			t.Fatal(err)
		}
		if nodes, err := s.ProviderNodes(dir); err != nil || !reflect.DeepEqual(nodes, expected) {
			t.Fatal("provider changed after reload", err)
		}
	}
	for _, bad := range []string{
		string(data[:len(data)-3]), string(data) + "{}", strings.Replace(string(data), `"port":443`, `"port":"bad"`, 1),
		string(block) + "---\nproxies: []\n",
	} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if nodes, err := s.ProviderNodes(dir); !errors.Is(err, ErrFormat) || len(nodes) != 0 {
			t.Fatal("partial disk generation accepted")
		}
	}
}

func TestYAMLVariants(t *testing.T) {
	for _, key := range []string{"proxies", "'proxies'", `"proxies"`} {
		raw := "\ufeff---\r\n  defaults: &common {" + yamlBase + ", port: '00443', tls: true}\r\n  " + key + " :\r\n    - {<<: *common, name: node}\r\n"
		s, err := Parse([]byte(raw))
		if err != nil || len(s.Nodes) != 1 || s.Nodes[0].Port != 443 || !s.Nodes[0].TLS || !s.Nodes[0].UDP {
			t.Fatal(key, err)
		}
	}
	for _, raw := range []string{
		"proxies:\n - {" + yamlBase + ", port: 443}\n - {port: bad, name: 'device revoked'}",
		"[" + nativeExample + `,{"outbounds":[{"settings":{"port":"bad"}}],"remarks":"device revoked"}]`,
	} {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrDenied) {
			t.Fatal("lost refusal", err)
		}
	}
}
