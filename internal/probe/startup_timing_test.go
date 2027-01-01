package probe

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"beam2pk/internal/subs"
	"go.yaml.in/yaml/v3"
)

// Measure only local process startup. No subscription, DNS, HTTP target or
// upstream connection. Real VLESS access is covered by TestMihomoLoopback.
func TestPanelLocalStartupTime(t *testing.T) {
	exe := os.Getenv("BEAM2PK_TEST_CORE")
	if exe == "" {
		t.Skip("set BEAM2PK_TEST_CORE to test a local Mihomo binary")
	}
	exe, err := filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"batch", "mixed"} {
		t.Run(kind, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := ln.Addr().(*net.TCPAddr).Port
			address := ln.Addr().String()
			var data []byte
			var report *issues
			if kind == "mixed" {
				cfg := baseConfig(nil, []string{"MATCH,REJECT"})
				cfg["mixed-port"] = port
				data, err = yaml.Marshal(cfg)
			} else {
				n := subs.Node{Host: "127.0.0.1", Port: 1, Type: "vless", Network: "tcp", UUID: "11111111-2222-4333-8444-555555555555"}
				data, _, err = config([]subs.Node{n}, port)
				report = &issues{codes: make([]string, 1)}
			}
			ln.Close()
			if err != nil {
				t.Fatal(err)
			}
			r := Runner{executable: exe}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			start := time.Now()
			p, err := r.launch(ctx, ctx, data, 0, report)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Stop()
			launched := time.Since(start)
			if err = p.ready(ctx, address); err != nil {
				t.Fatal(err)
			}
			t.Logf("case=%s launch_us=%d ready_us=%d", kind, launched.Microseconds(), time.Since(start).Microseconds())
		})
	}
}
