package subs

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestEndpointDNSRecovery(t *testing.T) {
	n := Node{Type: "vless", Name: "fixed", Host: "exit.unit.invalid", Port: 443, Network: "ws", TLS: true, WS: &WS{Path: "/ws"}, UUID: "11111111-2222-4333-8444-555555555555"}
	var d EndpointDNS
	a, b, c := netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("93.184.216.35"), netip.MustParseAddr("93.184.216.36")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	var answer []netip.Addr
	lookups := 0
	resolve := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host != n.Host || network != "ip" {
			t.Fatal("wrong endpoint")
		}
		lookups++
		return answer, nil
	}
	expect := func(want netip.Addr, ips ...netip.Addr) {
		t.Helper()
		answer = ips
		before := lookups
		got, err := d.pin(t.Context(), n, resolve)
		if err != nil || got.Host != want.String() || lookups != before+1 || got.Name != n.Name || got.SNI != n.Host || got.WS.Headers["Host"] != n.Host || got.WS.Path != "/ws" || n.WS.Headers != nil {
			t.Fatal("pin, SNI or WS identity lost", got.Host, err)
		}
	}
	expect(a, v6, a, b, c)
	if d.Confirmed() {
		t.Fatal("first launch announced rotation")
	}
	expect(a, b, c, a)
	d.Failed()
	expect(b, a, b, c)
	d.Failed()
	expect(c, a, a, b, c)
	d.Failed()
	expect(a, c, b, a)
	d.Stable()
	expect(a, b, a)
	answer = []netip.Addr{b, c}
	if msg := d.check(t.Context(), resolve); !strings.Contains(msg, "нет адреса") || strings.Contains(msg, n.Host) || d.current != a {
		t.Fatal("diagnosis changed the connection", msg)
	}
	expect(b, b, c)
	if !d.Confirmed() || d.Confirmed() {
		t.Fatal("wrong change notification")
	}
	expect(b, b)
	d.Failed()
	expect(b, v6, b)
	before := d
	for _, bad := range [][]netip.Addr{nil, {b, netip.MustParseAddr("10.0.0.1")}, {a, netip.MustParseAddr("::ffff:127.0.0.1")}} {
		answer = bad
		if _, err := d.pin(t.Context(), n, resolve); err == nil || d != before {
			t.Fatal("accepted unusable answer or mutated pin")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.pin(ctx, n, resolve); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, field := range []string{"port", "host"} {
		other := n
		if field == "host" {
			other.Host = "other.invalid"
		} else {
			other.Port++
		}
		if _, err := d.pin(t.Context(), other, resolve); !errors.Is(err, ErrAddress) {
			t.Fatal("changed endpoint")
		}
	}
	wire, err := json.Marshal(d)
	if err != nil || string(wire) != "{}" {
		t.Fatal("address retained in export")
	}
}

func TestEndpointDNSFixedAddress(t *testing.T) {
	n := Node{Type: "vless", Name: "fixed", Host: "93.184.216.34", SNI: "sni.invalid", Port: 443, TLS: true, Network: "grpc", GRPC: &GRPC{Service: "fixture"}, UUID: "11111111-2222-4333-8444-555555555555"}
	var d EndpointDNS
	for i := 0; i < 6; i++ {
		got, err := d.Pin(t.Context(), n)
		if err != nil || got.Host != n.Host || got.SNI != n.SNI || got.GRPC.Service != "fixture" || d.Confirmed() {
			t.Fatal("literal changed", err)
		}
		d.Failed()
	}
	if msg := d.Check(t.Context()); !strings.Contains(msg, "не нужна") || strings.Contains(msg, n.Host) {
		t.Fatal(msg)
	}
}
