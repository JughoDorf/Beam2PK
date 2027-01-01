package keenetic

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"beam2pk/internal/routing"
)

func BenchmarkTProxyCounters(b *testing.B) {
	raw := "Chain B2PK_TRIAL (1 references)\n pkts bytes target prot opt in out source destination\n" +
		strings.Repeat("   40 5650 RETURN all -- * * 0.0.0.0/0 192.168.0.0/16\n", 10) +
		strings.Repeat("    0    0 RETURN udp -- br0 * 0.0.0.0/0 0.0.0.0/0 udp dpt:3478\n", 32) +
		"   42 1000 TPROXY tcp -- * * 0.0.0.0/0 0.0.0.0/0\n   16  256 TPROXY udp -- * * 0.0.0.0/0 0.0.0.0/0"
	tr := Trial{overlay: make([]string, 32), run: func(string) (string, error) { return raw, nil }}
	b.ReportAllocs()
	for b.Loop() {
		if tcp, udp, ok := tr.counts(); !ok || tcp != 42 || udp != 16 {
			b.Fatal(tcp, udp, ok)
		}
	}
}

func BenchmarkTProxyRegionalInput(b *testing.B) {
	data, _, err := routing.ReadPinnedRanges(filepath.Join("..", "..", "..", "deployment", "keenetic", "data", "ru-lan.txt"))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := directEntries(data, io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}
