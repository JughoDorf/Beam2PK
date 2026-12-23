package keenetic

import (
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestHomeClients(t *testing.T) {
	home := netip.MustParsePrefix("192.168.30.1/26")
	for addr, allowed := range map[string]bool{"192.168.30.0": false, "192.168.30.1": false, "192.168.30.2": true, "192.168.30.62": true, "192.168.30.63": false, "192.168.30.90": false, "192.168.31.5": false, "127.0.0.1": false, "::1": false, "203.0.113.1": false} {
		if HomeClient(home, netip.MustParseAddr(addr)) != allowed {
			t.Fatal(addr)
		}
	}
}

func TestRedirectOnlyOnFirstRead(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	client.SetDeadline(time.Now().Add(time.Second))
	server.SetDeadline(time.Now().Add(time.Second))
	go func() {
		defer server.Close()
		buf := make([]byte, 64)
		c := limitedConn{Conn: server}
		c.Read(buf)
	}()
	io.WriteString(client, "GET / HTTP/1.1\r\nHost: foreign.invalid\r\n\r\n")
	b, _ := io.ReadAll(client)
	if !strings.Contains(string(b), "308 Permanent Redirect") || strings.Contains(string(b), "foreign.invalid") || !strings.Contains(string(b), "Location: https://pipe/") {
		t.Fatal("wrong redirect")
	}
}
