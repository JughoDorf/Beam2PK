package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestChatLocalOnlyAndCanceled(t *testing.T) {
	for _, invalid := range []string{
		"", ":8080", "127.0.0.1:0", "localhost:8080", "127.0.0.2:8080", "0.0.0.0:8080",
		"[::1]:8080", "127.0.0.1:65536", "127.0.0.1:8888/fake", "user@127.0.0.1:8888",
		"http://127.0.0.1:8080", "socks5://127.0.0.1:8080", "example.invalid:80",
	} {
		if chatAddress(invalid) {
			t.Fatalf("unexpected address accepted: %q", invalid)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct{ addr, status string }{{"", Invalid}, {"127.0.0.1:17890", "canceled"}} {
		results := CheckChat(ctx, tc.addr)
		names := []string{"chatgpt.com", "desktop.chat.openai.com", "auth.openai.com", "ws.chatgpt.com"}
		if len(results) != len(names) {
			t.Fatalf("unexpected target count %d", len(results))
		}
		for i, r := range results {
			kind := "https"
			if i == 3 {
				kind = "wss"
			}
			if r != (ChatCheck{Host: names[i], Kind: kind, Status: tc.status}) {
				t.Fatal(r)
			}
		}
	}
}

func TestChatSkipsBlockedLANOrProxy(t *testing.T) {
	rows := []RouteExplanation{
		{Host: "chatgpt.com", Route: "blocked"},
		{Host: "desktop.chat.openai.com", Route: "vpn", Proxy: &RouteExplanation{Route: "blocked"}},
		{Host: "auth.openai.com", Route: "blocked"},
		{Host: "ws.chatgpt.com", Route: "blocked"},
	}
	for _, c := range checkChatRoutes(t.Context(), "127.0.0.1:1", rows) {
		if c.Status != "blocked" || c.Code != 0 || c.MS != 0 {
			t.Fatal("denied destination must not be probed", c)
		}
	}
}

func TestChatUncertainLANPermission(t *testing.T) {
	const host = "chatgpt.com"
	for _, in := range []object{tunInbound(), transparentXray(TrialPort, "provider")} {
		for _, verdict := range []string{"deny", "local", "private-exit-tag"} {
			cfg := explainFixture(in,
				object{"ip": []string{"192.0.2.0/24"}, "outboundTag": "local"},
				object{"ip": []string{"198.51.100.0/24"}, "outboundTag": "private-exit-tag"},
				object{"domain": []string{"full:" + host}, "inboundTag": []string{"phone-tun", "home-tproxy"}, "outboundTag": verdict},
				object{"network": "tcp", "outboundTag": "private-exit-tag"})
			rows := indexXrayRoutes(cfg, "").explain(t.Context(), []string{host})
			if rows[0].Route != "unknown" || rows[0].Proxy.Route != "vpn" {
				t.Fatal(rows)
			}
			if (probePermission(host, rows) == "skipped") != (verdict == "deny") {
				t.Fatal("wrong permission for", verdict)
			}
			if verdict == "deny" {
				for _, c := range checkChatRoutes(t.Context(), "127.0.0.1:1", rows) {
					if c.Status != "skipped" || c.Code != 0 || c.MS != 0 {
						t.Fatal("ambiguous or missing rule must not reach network", c)
					}
				}
			}
		}
	}
}

func TestChatTransportUsesSOCKSHostname(t *testing.T) {
	const listener = "127.0.0.1:17890"
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	tr := chatTransport(ctx, listener)
	defer tr.CloseIdleConnections()
	if !tr.DisableKeepAlives || !tr.DisableCompression || tr.TLSClientConfig.InsecureSkipVerify ||
		tr.Protocols.HTTP2() || !tr.Protocols.HTTP1() {
		t.Fatal("unexpected proxy transport")
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	guard := chatTransport(stopped, listener)
	if _, err := guard.DialContext(stopped, "tcp", "example.invalid:443"); !errors.Is(err, ErrPort) {
		t.Fatal("direct dial guard missing")
	}
	// No network sockets. Inspect the SOCKS5 exchange over an in-memory pipe,
	// then refuse CONNECT before TLS. A direct dial or retry is a failure.
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	deadline, _ := ctx.Deadline()
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)
	tr.DialContext = func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != listener {
			return nil, ErrPort
		}
		return client, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://chatgpt.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	read := func(want string) {
		t.Helper()
		b := make([]byte, len(want))
		if _, err := io.ReadFull(server, b); err != nil || string(b) != want {
			t.Fatalf("unexpected SOCKS frame %x (%v)", b, err)
		}
	}
	read("\x05\x01\x00")
	if _, err := server.Write([]byte{5, 0}); err != nil {
		t.Fatal(err)
	}
	read("\x05\x01\x00\x03\x0bchatgpt.com\x01\xbb")
	if _, err := server.Write([]byte{5, 2, 0, 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || chatFailure(ctx, err) != Failed {
			t.Fatal("proxy refusal must stop the request", err)
		}
	case <-ctx.Done():
		t.Fatal("SOCKS rejection did not terminate request")
	}
}

func TestChatUpgradeRequiresChallenge(t *testing.T) {
	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	h := http.Header{}
	h.Set("Connection", "keep-alive, UpGrAdE")
	h.Set("Upgrade", "WebSocket")
	h.Set("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
	r := http.Response{TLS: &tls.ConnectionState{HandshakeComplete: true}, ProtoMajor: 1, ProtoMinor: 1, StatusCode: 101, Header: h}
	if chatStatus(&r, key) != "ok" || chatStatus(&r, "another-key") != "handshake" {
		t.Fatal("handshake challenge mismatch")
	}
	for _, change := range []func(http.Header){
		func(h http.Header) { h.Set("Connection", "not-upgrade") },
		func(h http.Header) { h.Del("Upgrade") },
		func(h http.Header) { h.Set("Upgrade", "h2c") },
		func(h http.Header) { h.Del("Sec-WebSocket-Accept") },
		func(h http.Header) { h.Add("Sec-WebSocket-Accept", "extra") },
		func(h http.Header) { h.Set("Sec-WebSocket-Protocol", "unknown") },
		func(h http.Header) { h.Set("Sec-WebSocket-Extensions", "unknown") },
	} {
		r.Header = h.Clone()
		change(r.Header)
		if got := chatStatus(&r, key); got != "handshake" {
			t.Fatal("invalid 101 accepted", got)
		}
	}
	for _, code := range []int{200, 204, 301, 302, 401, 403, 404, 429, 503} {
		r.StatusCode = code
		want := "http"
		if code < 300 {
			want = "ok"
		}
		if chatStatus(&r, "") != want || chatStatus(&r, key) != "http" {
			t.Fatalf("HTTP %d misclassified", code)
		}
	}
	r.TLS = nil
	r.StatusCode = 200
	if chatStatus(&r, "") != "tls" || chatFailure(t.Context(), context.DeadlineExceeded) != Timeout {
		t.Fatal("transport errors must not certify HTTPS")
	}
}
