package probe

import (
	"context"
	"crypto/rand"
	"crypto/sha1" // RFC 6455 handshake, not authentication.
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ChatCheck describes the response to an anonymous request through the
// running proxy. It cannot certify application routing or account access.
type ChatCheck struct {
	Host   string `json:"host"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Code   int    `json:"code,omitempty"`
	MS     int64  `json:"ms,omitempty"`
}

// CheckChat runs only on demand. No result affects gateway supervision.
// The caller cancels ctx when the local proxy session ends.
func CheckChat(ctx context.Context, address string) []ChatCheck {
	return checkChatRoutes(ctx, address, nil)
}

func probePermission(host string, routes []RouteExplanation) string {
	for _, row := range routes {
		if row.Host != host {
			continue
		}
		if row.Route == "blocked" || row.Proxy != nil && row.Proxy.Route == "blocked" {
			return "blocked"
		}
		allowed := func(r *RouteExplanation) bool {
			return r != nil && (r.Route == "vpn" || r.Route == "direct" || r.Route == "unknown" && r.safeAlternatives)
		}
		if allowed(&row) && allowed(row.Proxy) {
			return ""
		}
		break
	}
	return "skipped"
}

func checkChatRoutes(ctx context.Context, address string, routes []RouteExplanation) []ChatCheck {
	out := []ChatCheck{
		{Host: "chatgpt.com", Kind: "https"},
		{Host: "desktop.chat.openai.com", Kind: "https"},
		{Host: "auth.openai.com", Kind: "https"},
		{Host: "ws.chatgpt.com", Kind: "wss"},
	}
	return checkServiceHosts(ctx, address, routes, out, http.MethodGet)
}

// Probe fixed origins only. No media URLs, video identifiers, redirects,
// downloads or cookies. A response here proves only TLS/HTTP reachability.
func checkVideoRoutes(ctx context.Context, address string, routes []RouteExplanation) []ChatCheck {
	names := diagnosticNames("", "youtube")
	out := make([]ChatCheck, len(names))
	for i, host := range names {
		out[i] = ChatCheck{Host: host, Kind: "https"}
	}
	return checkServiceHosts(ctx, address, routes, out, http.MethodHead)
}

func checkServiceHosts(ctx context.Context, address string, routes []RouteExplanation, out []ChatCheck, method string) []ChatCheck {
	if !chatAddress(address) {
		for i := range out {
			out[i].Status = Invalid
		}
		return out
	}
	ctx, stop := context.WithTimeout(ctx, 2*httpsAttemptLimit)
	defer stop()
	parallelLimit(ctx, len(out), 2, func(i int) {
		if status := probePermission(out[i].Host, routes); status != "" {
			out[i].Status = status
			return
		}
		out[i].checkServiceHost(ctx, address, method)
	})
	for i := range out {
		if out[i].Status == "" {
			out[i].Status = chatFailure(ctx, ctx.Err())
		}
	}
	return out
}

func chatAddress(address string) bool {
	a, err := netip.ParseAddrPort(address)
	return err == nil && a.Addr().Is4() && a.Addr().As4() == [4]byte{127, 0, 0, 1} &&
		a.Port() != 0 && a.String() == address
}

// Pass the destination hostname to SOCKS5 even on Mihomo's mixed port.
// The only allowed TCP dial is the exact numeric loopback socket. In
// particular, ignore system proxies, host DNS and HTTP proxy fallback.
func chatTransport(ctx context.Context, address string) *http.Transport {
	protocols := &http.Protocols{}
	protocols.SetHTTP1(true)
	return &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "socks5h", Host: address}),
		Protocols:         protocols,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384,
		ReadBufferSize: 1024, WriteBufferSize: 512,
		DialContext: func(_ context.Context, network, endpoint string) (net.Conn, error) {
			if network != "tcp" || endpoint != address || !chatAddress(address) {
				return nil, ErrPort
			}
			// net/http may detach a dial from the request. This connection
			// is single-use, so cancellation also ends a stalled SOCKS greeting.
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp4", address)
			if err != nil {
				return nil, err
			}
			context.AfterFunc(ctx, func() { conn.Close() })
			return conn, nil
		},
	}
}

func (c *ChatCheck) checkServiceHost(ctx context.Context, address, method string) {
	ctx, cancel := context.WithTimeout(ctx, httpsAttemptLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+c.Host+"/", nil)
	if err != nil {
		c.Status = Invalid
		return
	}
	var key string
	if c.Kind == "wss" {
		var nonce [16]byte
		rand.Read(nonce[:])
		key = base64.StdEncoding.EncodeToString(nonce[:])
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Origin", "https://chatgpt.com")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", key)
	}
	tr := chatTransport(ctx, address)
	// Permit normal ALPN negotiation for HTTPS. The RFC 6455 upgrade
	// still requires HTTP/1.1 and must not silently negotiate HTTP/2.
	tr.Protocols.SetHTTP2(c.Kind == "https")
	defer tr.CloseIdleConnections()
	start := time.Now()
	// Exactly one exchange. A Location header is never parsed or followed.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		c.Status = chatFailure(ctx, err)
		return
	}
	defer resp.Body.Close()
	if ctx.Err() != nil {
		c.Status = chatFailure(ctx, ctx.Err())
		return
	}
	c.Code = resp.StatusCode
	c.MS = max(1, time.Since(start).Milliseconds())
	c.Status = chatStatus(resp, key)
}

func chatFailure(ctx context.Context, err error) string {
	var cert *tls.CertificateVerificationError
	var n net.Error
	switch {
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded), errors.As(err, &n) && n.Timeout():
		return Timeout
	case errors.As(err, &cert):
		return "tls"
	default:
		return Failed
	}
}

func chatStatus(resp *http.Response, key string) string {
	if resp.TLS == nil || !resp.TLS.HandshakeComplete {
		return "tls"
	}
	if key == "" {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return "ok"
		}
		return "http"
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return "http"
	}
	h := resp.Header
	upgrade := h.Values("Upgrade")
	accept := h.Values("Sec-WebSocket-Accept")
	hash := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if resp.ProtoMajor != 1 || resp.ProtoMinor != 1 ||
		len(upgrade) != 1 || !strings.EqualFold(strings.TrimSpace(upgrade[0]), "websocket") ||
		len(accept) != 1 || strings.TrimSpace(accept[0]) != base64.StdEncoding.EncodeToString(hash[:]) ||
		len(h.Values("Sec-WebSocket-Protocol")) != 0 || len(h.Values("Sec-WebSocket-Extensions")) != 0 {
		return "handshake"
	}
	for _, line := range h.Values("Connection") {
		for token := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return "ok"
			}
		}
	}
	return "handshake"
}
