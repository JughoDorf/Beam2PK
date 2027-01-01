package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"beam2pk/internal/subs"
	"go.yaml.in/yaml/v3"
)

// The client sees a silent loopback sink. Only the VLESS server redirects
// to the actual fixture. Neither a direct path nor a rejected relay can pass.
// No host routes, provider, external DNS, real account or LAN listener.
func TestUDPRelayLoopback(t *testing.T) {
	mh, xr := os.Getenv("BEAM2PK_TEST_CORE"), os.Getenv("BEAM2PK_TEST_XRAY")
	if mh == "" || xr == "" {
		t.Skip("requires both local test cores")
	}
	for _, name := range []string{"mihomo", "xray"} {
		t.Run(name, func(t *testing.T) {
			relayLoopback(t, name, mh, xr)
		})
	}
}

func relayLoopback(t *testing.T, name, mh, xr string) {
	t.Helper()
	runner := func(path string) Runner {
		p, err := filepath.Abs(path)
		if err != nil {
			t.Fatal(err)
		}
		return Runner{executable: p}
	}
	socket := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", udpLocal(0))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	tcpPort := func() *net.TCPAddr {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const uuid = "11111111-2222-4333-8444-555555555555"
	const host = "127.0.0.1"
	dest, sink := socket(), socket()
	server := tcpPort()
	xray := runner(xr)
	peer, err := xray.launchXray(ctx, ctx, object{
		"log": object{"loglevel": "none"},
		"inbounds": []object{{
			"listen": host, "port": server.Port, "protocol": "vless",
			"settings": object{"decryption": "none", "clients": []object{{"id": uuid}}},
		}},
		"outbounds": []object{{
			// Authorize only the dynamically bound UDP responder. Xray's
			// server default rejects loopback, including the redirect target.
			"protocol": "freedom", "settings": object{
				"redirect": dest.LocalAddr().String(),
				"finalRules": []object{
					{"action": "allow", "network": "udp", "ip": []string{"127.0.0.1/32"}, "port": dest.LocalAddr().(*net.UDPAddr).Port},
					{"action": "block", "network": "tcp,udp"},
				},
			},
		}},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Stop()
	if err = peer.ready(ctx, server.String()); err != nil {
		t.Fatal("local peer", err)
	}
	held := []*net.UDPConn{socket(), socket()}
	var ports udpRelays
	for i, c := range held {
		ports[i] = uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}
	check := tcpPort()
	for _, c := range held {
		c.Close()
	}
	var client *process
	if name == "mihomo" {
		node := subs.Node{Name: "selected-vless", Host: host, Port: server.Port, UUID: uuid, Network: "tcp", Type: "vless", UDP: true}
		cfg := ports.mihomo(baseConfig([]subs.Node{node}, []string{"MATCH,REJECT"}))
		cfg["mixed-port"] = check.Port
		for _, tunnel := range cfg["tunnels"].([]object) {
			tunnel["target"] = sink.LocalAddr().String()
		}
		raw, e := yaml.Marshal(cfg)
		if e != nil {
			t.Fatal(e)
		}
		client, err = runner(mh).launch(ctx, ctx, raw, 0, nil)
	} else {
		cfg := ports.xray(object{
			"log": object{"loglevel": "none"},
			"inbounds": []object{{
				"listen": host, "port": check.Port, "protocol": "socks", "settings": object{"udp": false},
			}},
			"outbounds": []object{
				{"tag": "deny", "protocol": "blackhole"},
				{"tag": "selected", "protocol": "vless", "settings": object{
					"address": host, "port": server.Port, "id": uuid, "encryption": "none",
				}},
			},
			"routing": object{"rules": []object{{"type": "field", "network": "tcp,udp", "outboundTag": "deny"}}},
		}, "selected")
		for _, in := range cfg["inbounds"].([]object)[1:] {
			settings := in["settings"].(object)
			settings["address"], settings["port"] = host, sink.LocalAddr().(*net.UDPAddr).Port
		}
		client, err = xray.launchXray(ctx, ctx, cfg, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer client.Stop()
	if err = client.ready(ctx, check.String()); err != nil {
		t.Fatal("local diagnostic client", err)
	}
	// A STUN exchange followed by a DNS datagram for test.invalid.
	// This covers UDP transport, not router DNS selection or interception.
	stun := make([]byte, 20)
	binary.BigEndian.PutUint16(stun, 1)
	binary.BigEndian.PutUint32(stun[4:], stunCookie)
	copy(stun[8:], "test-packet1")
	reply := append(bytes.Clone(stun), 0, 32, 0, 8, 0, 1, 1, 2, 1, 2, 3, 4)
	reply[0], reply[3] = 1, 12
	if _, ok := stunReply(reply); !ok {
		t.Fatal("invalid STUN fixture")
	}
	dns := []byte{4, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, 't', 'e', 's', 't', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 1, 0, 1}
	nxdomain := bytes.Clone(dns)
	nxdomain[2], nxdomain[3] = 0x81, 0x83
	for i, pair := range [][2][]byte{{stun, reply}, {dns, nxdomain}} {
		c := socket()
		deadline := time.Now().Add(4 * time.Second)
		if c.SetDeadline(deadline) != nil || dest.SetDeadline(deadline) != nil {
			t.Fatal("cannot set local deadlines")
		}
		target := udpLocal(ports[i])
		if _, err := c.WriteToUDP(pair[0], target); err != nil {
			t.Fatal(err)
		}
		var buf [512]byte
		n, from, err := dest.ReadFromUDP(buf[:])
		if err != nil || !from.IP.IsLoopback() || !bytes.Equal(buf[:n], pair[0]) {
			t.Fatalf("relay %d did not deliver the query through VLESS: %v", i, err)
		}
		if _, err = dest.WriteToUDP(pair[1], from); err != nil {
			t.Fatal(err)
		}
		n, from, err = c.ReadFromUDP(buf[:])
		if err != nil || !from.IP.Equal(target.IP) || from.Port != target.Port || !bytes.Equal(buf[:n], pair[1]) {
			t.Fatalf("relay %d did not return the exact reply: %v", i, err)
		}
	}
}
