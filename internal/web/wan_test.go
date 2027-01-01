package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"beam2pk/internal/probe"
)

func wanResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, TLS: &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}, Body: io.NopCloser(strings.NewReader(body))}
}

const yaText = "# ya.ru\r\n\r\nUser-agent: *\r\nDisallow: /?\r\n"

func TestWANRejectsPortalAndUntrustedTLS(t *testing.T) {
	for _, test := range []string{"redirect", "portal", "text", "status", "tls", "unverified", "oversize", "cert", "dns", "stalled"} {
		t.Run(test, func(t *testing.T) {
			calls := 0
			w := wanVerifier{timeout: 10 * time.Millisecond, tr: wanRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Scheme != "https" || r.URL.String() != wanSites[calls-1].url || len(r.Header) > 0 {
					t.Error("wrong request")
				}
				code := 204
				if r.URL.Hostname() == "ya.ru" {
					code = 200
				}
				res := wanResponse(code, yaText)
				switch test {
				case "redirect":
					res.StatusCode = 302
				case "portal":
					res.StatusCode = 200
					res.Header.Set("Content-Type", "text/html")
				case "text":
					res = wanResponse(200, "User-agent: *\n")
				case "status":
					res.StatusCode = 403
				case "tls":
					res.TLS = nil
				case "unverified":
					res.TLS.VerifiedChains = nil
				case "oversize":
					res = wanResponse(200, strings.Repeat("x", 257)+yaText)
				case "cert":
					return nil, &tls.CertificateVerificationError{Err: errors.New("secret")}
				case "dns":
					return nil, &net.DNSError{Err: "secret"}
				case "stalled":
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return res, nil
			})}
			if w.check(t.Context()) || calls != 3 || w.last.Load().Failures != 1 || w.last.Load().Site != "" {
				t.Fatal("unverified direct path accepted")
			}
			b, _ := json.Marshal(w.last.Load())
			if strings.Contains(string(b), "secret") || strings.Contains(string(b), "https:") {
				t.Fatal("unsafe diagnostic", string(b))
			}
		})
	}
}

func TestWANFallbackPreservesVPNAndLeases(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	f, j := &fakeForward{}, &fakeJobs{}
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	v := &homeVPN{link: f, jobs: j, network: &networkOptions{Mode: "tun", Scope: "home", Reconnect: true}, subscription: s.ID, profile: s.Selected, reconnect: true}
	v.initWAN()
	a.vpn = v
	a.conn = connection{core: core, best: "working", since: 123}
	n := 0
	down := false
	v.wan.tr = wanRoundTrip(func(r *http.Request) (*http.Response, error) {
		n++
		if !down && r.URL.Hostname() == "ya.ru" {
			return wanResponse(200, yaText), nil
		}
		return nil, context.DeadlineExceeded
	})
	a.checkHome(t.Context(), v, false)
	if n != 3 || f.count != 1 || f.closed || j.closed || !core.Alive() || a.conn.since != 123 || v.wan.last.Load().Fallbacks != 1 {
		t.Fatal("missed fallback", n, v.wan.last.Load())
	}
	a.checkHome(t.Context(), v, false)
	if n != 4 || f.count != 2 || v.wan.last.Load().Attempts != 1 {
		t.Fatal("did not prefer working endpoint", n)
	}
	down = true
	a.checkHome(t.Context(), v, false)
	if n != 7 || f.count != 2 || !f.closed || v.link != nil || core.Alive() || j.closed || v.failedExit != "" || v.retryAt.IsZero() || v.wan.last.Load().Failures != 1 {
		t.Fatal("failed to release interception", n, v.failedExit)
	}
	a.stop("")
}

func TestWANDoesNotCertifyVPN(t *testing.T) {
	v := &homeVPN{}
	v.initWAN()
	v.wan.tr = wanRoundTrip(func(r *http.Request) (*http.Response, error) { return wanResponse(204, ""), nil })
	if !v.direct(t.Context()) || v.wan.last.Load().Attempts != 1 {
		t.Fatal("healthy path")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if v.direct(ctx) {
		t.Fatal("cached success")
	}
	invalid := &fakeGateway{make(chan struct{}), false, "PROXY"}
	if res, ok := healthyPaths(t.Context(), invalid, v.direct); ok || res.Problem != probe.Timeout {
		t.Fatal("direct masked broken VPN")
	}
}

// 24 hours at 15 s per call. This is a deterministic simulation, with no
// timers, provider refresh, core process or external network access.
func TestWANIntermittentSitesAcrossDay(t *testing.T) {
	a := autoFixture(t)
	s := a.lib.Current()
	f, j := &fakeForward{}, &fakeJobs{}
	core := &fakeGateway{make(chan struct{}), true, "PROXY"}
	v := &homeVPN{link: f, jobs: j, network: &networkOptions{Mode: "tun", Scope: "home", Routing: probe.RouteOptions{Mode: "ru"}, Reconnect: true},
		subscription: s.ID, profile: s.Selected, reconnect: true}
	v.initWAN()
	a.vpn, a.conn = v, connection{core: core, best: "verified", since: 123}
	defer a.stop("")
	calls, outages := 0, 0
	localOnly := false
	v.wan.tr = wanRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Hostname() == "ya.ru" {
			if localOnly {
				return wanResponse(200, yaText), nil
			}
			return wanResponse(302, ""), nil
		}
		if localOnly {
			return nil, context.DeadlineExceeded
		}
		return wanResponse(204, ""), nil
	})
	for tick := range 5760 {
		localOnly = tick%288 >= 50 && tick%288 < 54
		if tick%288 == 50 {
			outages++
		}
		a.checkHome(t.Context(), v, false)
		if a.vpn != v || a.conn.core != core || f.closed || j.closed || a.conn.since != 123 || f.count != tick+1 {
			t.Fatalf("healthy session interrupted at tick %d", tick)
		}
	}
	last := v.wan.last.Load()
	if last.Failures != 0 || last.Fallbacks != 2*outages || calls != 5760+3*outages || last.Site != "Google" {
		t.Fatal("unexpected checks", calls, last)
	}
}
