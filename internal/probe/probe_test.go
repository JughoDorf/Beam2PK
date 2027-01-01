package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"beam2pk/internal/subs"
)

// A test double accepts only this test's UUID and explicitly assigned loopback
// destinations. It cannot forward to an arbitrary client-supplied address.
func TestMihomoLoopback(t *testing.T) {
	exe := os.Getenv("BEAM2PK_TEST_CORE")
	if exe == "" {
		t.Skip("set BEAM2PK_TEST_CORE for the isolated integration test")
	}
	exe, err := filepath.Abs(exe)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	var resumed atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS.DidResume {
			resumed.Add(1)
		}
		if r.URL.Path == "/stall" {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/")
			w.WriteHeader(302)
			return
		}
		w.WriteHeader(204)
	}))
	defer target.Close()
	pool := x509.NewCertPool()
	pool.AddCert(target.Certificate())
	addr := target.Listener.Addr().(*net.TCPAddr)
	const uuid = "11111111-2222-4333-8444-555555555555"
	const localAlias = "fixture.localhost"
	fixture := func(primary *net.TCPAddr, counter *atomic.Int32, additional ...*net.TCPAddr) net.Listener {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					c.SetDeadline(time.Now().Add(8 * time.Second))
					var head [18]byte
					if _, e := io.ReadFull(c, head[:]); e != nil || head[0] != 0 || hex.EncodeToString(head[1:17]) != strings.ReplaceAll(uuid, "-", "") {
						return
					}
					if _, e := io.CopyN(io.Discard, c, int64(head[17])); e != nil {
						return
					}
					var dest [4]byte
					if _, e := io.ReadFull(c, dest[:]); e != nil || dest[0] != 1 {
						return
					}
					addr := primary
					port := int(binary.BigEndian.Uint16(dest[1:3]))
					for _, extra := range additional {
						if port == extra.Port {
							addr = extra
							break
						}
					}
					if port != addr.Port || !addr.IP.IsLoopback() {
						return
					}
					switch dest[3] {
					case 1:
						var ip [4]byte
						if _, e := io.ReadFull(c, ip[:]); e != nil || !net.IP(ip[:]).Equal(addr.IP) {
							return
						}
					case 2:
						var name [1 + len(localAlias)]byte
						if _, e := io.ReadFull(c, name[:]); e != nil || int(name[0]) != len(localAlias) || string(name[1:]) != localAlias {
							return
						}
					default:
						return
					}
					upstream, e := net.DialTimeout("tcp4", addr.String(), time.Second)
					if e != nil {
						return
					}
					defer upstream.Close()
					counter.Add(1)
					c.Write([]byte{0, 0})
					go func() { io.Copy(upstream, c); upstream.Close() }()
					io.Copy(c, upstream)
				}()
			}
		}()
		return ln
	}
	var entryHits, exitHits atomic.Int32
	ln := fixture(addr, &exitHits)
	n := subs.Node{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Network: "tcp", UUID: uuid, Type: "vless"}
	bad := n
	bad.UUID = "00000000-2222-4333-8444-555555555555"
	r := Runner{executable: exe, target: target.URL, tlsConfig: &tls.Config{RootCAs: pool}, pin: func(_ context.Context, n subs.Node) (subs.Node, error) { return n, nil }}
	res, e := r.Measure(context.Background(), []subs.Node{n, bad})
	if e != nil || len(res) != 2 || res[0].MS < 1 || res[1].MS != 0 || requests.Load() != 1 {
		t.Fatalf("expected exactly one authenticated request, got %v, %v, hits=%d", res, e, requests.Load())
	}
	t.Logf("local VLESS and HTTPS 204: %d ms, rejected UUID: %s", res[0].MS, res[1].Problem)
	r.target += "/redirect"
	res, e = r.Measure(context.Background(), []subs.Node{n})
	if e != nil || res[0].Problem != Unexpected || res[0].MS != 0 || requests.Load() != 2 {
		t.Fatalf("redirect: %v %v", res, e)
	}
	r.target = target.URL
	t.Run("router local only with split rules", func(t *testing.T) {
		if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "rules")); os.IsNotExist(err) {
			t.Skip("no MRS fixture")
		}
		router := r
		router.Gateway = true
		router.LocalOnly = true
		router.SplitRU = true
		if e := router.TrialSelfTest(context.Background()); e != nil {
			t.Fatal(e)
		}
		handle, measured, e := router.Start(context.Background(), n, 0, 0)
		if e != nil {
			t.Fatal(e)
		}
		defer handle.Stop()
		if !measured.Accessible() || !handle.Alive() || !handle.Check(context.Background()).Accessible() {
			t.Fatal("invalid 204 via loopback")
		}
	})
	t.Run("second HTTPS target through VLESS", func(t *testing.T) {
		before := requests.Load()
		alt := r
		alt.target = target.URL + "/redirect"
		alt.alternate = target.URL
		out, err := alt.Measure(context.Background(), []subs.Node{n, bad})
		if err != nil || len(out) != 2 || !out[0].Backup || out[0].HTTPStatus != 204 || out[0].MS < 1 || out[1].MS != 0 || requests.Load() != before+2 {
			t.Fatal("failed fallback", out, err)
		}
	})
	t.Run("timed gateway check survives a stalled target", func(t *testing.T) {
		router := r
		router.Gateway, router.LocalOnly = true, true
		router.alternate = target.URL
		s, result, err := router.Start(context.Background(), n, 0, 0)
		if err != nil || !result.Accessible() {
			t.Fatal("gateway start", err, result)
		}
		defer s.Stop()
		s.(*localSession).runner.target = target.URL + "/stall"
		before := exitHits.Load()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		got := s.Check(ctx)
		if !got.Accessible() || !got.Backup || ctx.Err() != nil || exitHits.Load() != before+2 {
			t.Fatal("expected 204 via the same VLESS exit before deadline", got, ctx.Err(), exitHits.Load()-before)
		}
		prev := resumed.Load()
		if got = s.Check(t.Context()); !got.Accessible() || !got.Backup || exitHits.Load() != before+3 || resumed.Load() != prev+1 {
			t.Fatal("expected fresh VLESS request and TLS resumption on the healthy target", got, exitHits.Load()-before)
		}
		live := s.(*localSession)
		live.runner.target = target.URL
		live.runner.alternate = target.URL + "/redirect"
		if got = s.Check(t.Context()); !got.Accessible() || got.Backup || exitHits.Load() != before+5 {
			t.Fatal("expected primary recovery", got, exitHits.Load()-before)
		}
		if got = s.Check(t.Context()); !got.Accessible() || got.Backup || exitHits.Load() != before+6 {
			t.Fatal("retried unhealthy backup", got, exitHits.Load()-before)
		}
		if r.tlsConfig.ClientSessionCache != nil {
			t.Fatal("gateway TLS cache leaked into candidate measurements")
		}
	})
	previous := requests.Load()
	broken := n
	broken.Type = "incompatible"
	res, e = r.Measure(context.Background(), []subs.Node{broken, n})
	if e != nil || len(res) != 2 || res[0].Problem != Invalid || res[1].MS < 1 || requests.Load() != previous+1 {
		t.Fatalf("bad neighbor: %v %v", res, e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, e = r.Measure(ctx, []subs.Node{n})
	if e != nil || res[0].MS != 0 || requests.Load() != previous+1 {
		t.Fatal("canceled request was sent")
	}
	t.Run("persistent HTTP and SOCKS5", func(t *testing.T) {
		parent, cancel := context.WithCancel(context.Background())
		s, result, err := r.Start(parent, n, 0, 0)
		cancel()
		if err != nil || result.MS == 0 {
			t.Fatal("start", err, result)
		}
		defer s.Stop()
		address := s.(*localSession).address
		if s.Check(context.Background()).MS == 0 {
			t.Fatal("session did not outlive startup")
		}
		got := r.request(context.Background(), &url.URL{Scheme: "socks5", Host: address})
		if got.MS == 0 || requests.Load() != previous+4 {
			t.Fatal("SOCKS5", got, requests.Load())
		}
		port := s.(*localSession).address
		tcp, _ := net.ResolveTCPAddr("tcp4", port)
		if _, _, err = r.Start(context.Background(), n, tcp.Port, 0); err != ErrPort || !s.Alive() {
			t.Fatal("port conflict", err)
		}
		s.Stop()
		if s.Alive() {
			t.Fatal("still running")
		}
		if c, err := net.DialTimeout("tcp4", address, 100*time.Millisecond); err == nil {
			c.Close()
			t.Fatal("still listening")
		}
		if session, badResult, err := r.Start(context.Background(), bad, tcp.Port, 0); session != nil || err != ErrAccess || badResult.MS != 0 {
			t.Fatal("invalid UUID connected", err)
		}
	})
	t.Run("two hop must reach the intended exit", func(t *testing.T) {
		entry := fixture(ln.Addr().(*net.TCPAddr), &entryHits)
		relay := n
		relay.Port = entry.Addr().(*net.TCPAddr).Port
		dest := n
		dest.Via = &relay
		invalid := bad
		invalid.Via = &relay
		before := exitHits.Load()
		results, err := r.Measure(context.Background(), []subs.Node{dest, invalid})
		if err != nil || len(results) != 2 || results[0].MS < 1 || !results[0].ViaRelay || results[1].MS != 0 || entryHits.Load() < 2 || exitHits.Load() != before+1 {
			t.Fatalf("chain: %+v, %v", results, err)
		}
		session, res, err := r.Start(context.Background(), dest, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Stop()
		if !res.ViaRelay || !session.Check(context.Background()).ViaRelay || entryHits.Load() < 4 || exitHits.Load() != before+3 {
			t.Fatal("session bypassed route")
		}
		if failed, _, e := r.Start(context.Background(), invalid, 0, 0); failed != nil || e == nil {
			t.Fatal("bad exit accepted")
		}
		if _, err = r.pinRoute(context.Background(), subs.Node{Host: n.Host, Port: n.Port, Via: &n}); err == nil {
			t.Fatal("loop")
		}
	})
	t.Run("split routes preserve VLESS preflight", func(t *testing.T) {
		if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "rules")); os.IsNotExist(err) {
			t.Skip("prepare the optional MRS rules first")
		}
		split := r
		split.SplitRU = true
		if err := split.CheckRules(); err != nil {
			t.Fatal(err)
		}
		before := exitHits.Load()
		session, res, err := split.Start(context.Background(), n, 0, 0)
		if err != nil || res.MS == 0 {
			t.Fatal("split start", err, res)
		}
		defer session.Stop()
		if exitHits.Load() != before+1 {
			t.Fatal("preflight bypassed VLESS")
		}
		local := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
		local.Listener.Close()
		local.Listener, err = net.Listen("tcp4", "127.0.0.2:0")
		if err != nil {
			t.Fatal(err)
		}
		local.Start()
		defer local.Close()
		transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: session.(*localSession).address})}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		response, err := client.Get(local.URL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 204 || exitHits.Load() != before+1 {
			t.Fatal("private destination was not sent directly", response.StatusCode)
		}
		if failed, invalid, err := split.Start(context.Background(), bad, 0, 0); failed != nil || err != ErrAccess || invalid.MS > 0 {
			t.Fatal("direct false positive", err, invalid)
		}
	})
	t.Run("Xray native HTTP SOCKS5 and strict access", func(t *testing.T) {
		exe := os.Getenv("BEAM2PK_TEST_XRAY")
		if exe == "" {
			t.Skip("set BEAM2PK_TEST_XRAY")
		}
		xr := r
		xr.executable, _ = filepath.Abs(exe)
		xr.pin = func(_ context.Context, node subs.Node) (subs.Node, error) { node.Host = n.Host; return node, nil }
		example := `{"remarks":"example","outbounds":[{"protocol":"vless","tag":"vpn","settings":{"address":"test.invalid","port":%d,"id":"%s","encryption":"none"},"streamSettings":{"network":"tcp"}},{"protocol":"freedom","tag":"free"}],"routing":{"rules":[{"network":"tcp,udp","outboundTag":"free"}]}}`
		parse := func(id string) subs.Subscription {
			v, e := subs.Parse([]byte(fmt.Sprintf(example, n.Port, id)))
			if e != nil {
				t.Fatal(e)
			}
			return v
		}
		sub := parse(uuid)
		before := exitHits.Load()
		results, err := xr.MeasureXray(context.Background(), sub.Profiles, sub.Nodes, true)
		if err != nil || results[sub.Profiles[0].ID].MS < 1 || exitHits.Load() != before+1 {
			t.Fatal("native measurement", results, err)
		}
		session, res, _, err := xr.StartXray(context.Background(), sub.Profiles[0], sub.Nodes, true, 0, 0)
		if err != nil || res.MS == 0 {
			t.Fatal("native start", res, err)
		}
		defer session.Stop()
		if xr.request(context.Background(), &url.URL{Scheme: "socks5", Host: session.(*localSession).address}).MS == 0 || exitHits.Load() != before+3 {
			t.Fatal("SOCKS or HTTP bypassed the selected exit")
		}
		session.Stop()
		sub = parse(bad.UUID)
		if invalid, _, _, e := xr.StartXray(context.Background(), sub.Profiles[0], sub.Nodes, true, 0, 0); invalid != nil || e == nil {
			t.Fatal("invalid UUID produced success via DIRECT")
		}
		if exitHits.Load() != before+3 {
			t.Fatal("unexpected VLESS requests")
		}
		good := parse(uuid)
		alias := good.Profiles[0]
		alias.ID = "duplicate"
		combined := append(append(good.Profiles, alias), sub.Profiles[0])
		combined[2].Members = []int{1}
		before = exitHits.Load()
		tested, e := xr.MeasureXray(context.Background(), combined, append(good.Nodes, sub.Nodes...), false)
		if e != nil || len(tested) != 3 || !tested[alias.ID].Accessible() || !tested[good.Profiles[0].ID].Accessible() || tested[combined[2].ID].Accessible() || exitHits.Load() != before+1 {
			t.Fatal("batched exits must isolate failures and share duplicates", tested, e)
		}
	})
	t.Run("router Xray explicit exit only", func(t *testing.T) {
		exe := os.Getenv("BEAM2PK_TEST_XRAY")
		if exe == "" {
			t.Skip("set BEAM2PK_TEST_XRAY")
		}
		var a, b atomic.Int32
		first, second := fixture(addr, &a), fixture(addr, &b)
		vless := func(tag string, ln net.Listener) string {
			return fmt.Sprintf(`{"protocol":"vless","tag":"%s","settings":{"address":"test.invalid","port":%d,"id":"%s","encryption":"none"},"streamSettings":{"network":"tcp"}}`, tag, ln.Addr().(*net.TCPAddr).Port, uuid)
		}
		xr := r
		xr.executable, _ = filepath.Abs(exe)
		xr.Gateway, xr.LocalOnly = true, true
		xr.pin = func(_ context.Context, node subs.Node) (subs.Node, error) { node.Host = "127.0.0.1"; return node, nil }
		xr.Routing = RouteOptions{Mode: "global"}
		// Match ordinary requests against a conflicting provider rule.
		// The only allowed upstream of either fixture is the same TLS server.
		raw := fmt.Sprintf(`{"remarks":"main","outbounds":[%s,%s,{"tag":"free","protocol":"freedom"}],"routing":{"rules":[{"domain":["full:fixture.localhost"],"outboundTag":"free"},{"network":"tcp,udp","balancerTag":"all"}],"balancers":[{"tag":"all","selector":["exit"],"strategy":{"type":"leastLoad","settings":{"maxRTT":"5s"}}}]},"burstObservatory":{"pingConfig":{"destination":"https://www.gstatic.com/generate_204","interval":"2m","timeout":"5s","sampling":1}}}`, vless("exitA", first), vless("exitB", second))
		sub, err := subs.Parse([]byte(raw))
		if err != nil || len(sub.Profiles) != 1 || len(sub.Nodes) != 2 {
			t.Fatal("test profile", err)
		}
		access := func(x Runner, sub subs.Subscription) (string, *atomic.Int32) {
			t.Helper()
			session, res, name, err := x.StartXray(context.Background(), sub.Profiles[0], sub.Nodes, true, 0, 0)
			if err != nil || !res.Accessible() || session == nil {
				t.Fatal("connect", err, res)
			}
			defer session.Stop()
			if name != sub.Profiles[0].Pinned {
				t.Fatal("verified a different exit")
			}
			var counter *atomic.Int32
			for _, node := range sub.Nodes {
				if node.Name == name {
					if node.Port == first.Addr().(*net.TCPAddr).Port {
						counter = &a
					} else {
						counter = &b
					}
				}
			}
			if counter == nil {
				t.Fatal("unknown exit")
			}
			before := counter.Load()
			if !session.Check(context.Background()).Accessible() || counter.Load() != before+1 {
				t.Fatal("watchdog used a different exit")
			}
			client := x
			client.target = fmt.Sprintf("https://%s:%d/", localAlias, addr.Port)
			client.tlsConfig = &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
			res = client.once(context.Background(), &url.URL{Scheme: "socks5", Host: session.(*localSession).address})
			if !res.Accessible() || counter.Load() != before+2 {
				t.Fatal("normal traffic missed the tested VLESS exit", res)
			}
			return name, counter
		}
		refuse := func(want error) {
			t.Helper()
			hitsA, hitsB := a.Load(), b.Load()
			handle, _, _, err := xr.StartXray(t.Context(), sub.Profiles[0], sub.Nodes, true, 0, 0)
			if handle != nil {
				handle.Stop()
				t.Fatal("started a listener without a valid explicit choice")
			}
			if err != want || hitsA != a.Load() || hitsB != b.Load() {
				t.Fatal("unexpected refusal or traffic to another exit", err)
			}
		}
		refuse(errNativeExits)
		sub.Profiles[0].Pinned = sub.Nodes[0].Name
		name, previous := access(xr, sub)
		if previous != &a || b.Load() != 0 {
			t.Fatal("unselected listener received traffic")
		}
		oldHits := previous.Load()
		xr.ExcludeExit = name
		refuse(ErrExitPolicy)
		xr.ExcludeExit = ""
		sub.Profiles[0].Pinned = sub.Nodes[1].Name
		other, current := access(xr, sub)
		if other == name || current != &b || previous.Load() != oldHits {
			t.Fatal("explicit switch did not isolate the selected listener")
		}
		xr.Routing = RouteOptions{Mode: "custom", VPN: []string{localAlias}, Direct: []string{"127.0.0.1"}}
		again, current := access(xr, sub)
		if again != other || current != &b || previous.Load() != oldHits {
			t.Fatal("custom routing changed the selected endpoint")
		}
	})
	// Use a hostname distinct from the health-check target. Normal clients
	// must traverse the selected VLESS exit without relying on a check rule.
	for _, engine := range []string{"Mihomo", "Xray"} {
		t.Run("application proxy "+engine, func(t *testing.T) {
			plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != "GET" || req.URL.RequestURI() != "/app?test=1" || !strings.HasPrefix(req.Host, localAlias+":") {
					w.WriteHeader(400)
					return
				}
				w.WriteHeader(204)
			}))
			defer plain.Close()
			plainAddr := plain.Listener.Addr().(*net.TCPAddr)
			var hits atomic.Int32
			endpoint := fixture(addr, &hits, plainAddr)
			node := n
			node.Port = endpoint.Addr().(*net.TCPAddr).Port
			local := r
			var session Session
			var result Result
			var err error
			if engine == "Xray" {
				path := os.Getenv("BEAM2PK_TEST_XRAY")
				if path == "" {
					t.Skip("set BEAM2PK_TEST_XRAY")
				}
				local.executable, err = filepath.Abs(path)
				if err != nil {
					t.Fatal(err)
				}
				local.pin = func(_ context.Context, v subs.Node) (subs.Node, error) { v.Host = node.Host; return v, nil }
				data := fmt.Sprintf(`{"outbounds":[{"protocol":"vless","tag":"vpn","settings":{"address":"test.invalid","port":%d,"id":"%s","encryption":"none"},"streamSettings":{"network":"tcp"}}]}`, node.Port, uuid)
				sub, errParse := subs.Parse([]byte(data))
				if errParse != nil {
					t.Fatal(errParse)
				}
				session, result, _, err = local.StartXray(t.Context(), sub.Profiles[0], sub.Nodes, true, 0, 0)
			} else {
				session, result, err = local.Start(t.Context(), node, 0, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer session.Stop()
			if !result.Accessible() || hits.Load() != 1 {
				t.Fatal("preflight missed the VLESS fixture")
			}
			proxy := &url.URL{Scheme: "http", Host: session.(*localSession).address}
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 4 * time.Second}
			resp, err := client.Get(fmt.Sprintf("http://%s:%d/app?test=1", localAlias, plainAddr.Port))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 204 || hits.Load() != 2 {
				t.Fatalf("HTTP status %d, exit hits %d", resp.StatusCode, hits.Load())
			}
			local.target = fmt.Sprintf("https://%s:%d/", localAlias, addr.Port)
			local.tlsConfig = &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
			for i, scheme := range []string{"http", "socks5"} {
				proxy.Scheme = scheme
				got := local.once(t.Context(), proxy)
				if !got.Accessible() || hits.Load() != int32(i+3) {
					t.Fatalf("%s missed VLESS exit: %+v, exit hits %d", scheme, got, hits.Load())
				}
			}
		})
	}
	t.Run("expiry", func(t *testing.T) {
		s, _, err := r.Start(context.Background(), n, 0, time.Now().Unix()+2)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Stop()
		select {
		case <-s.(*localSession).done:
		case <-time.After(4 * time.Second):
			t.Fatal("expiry ignored")
		}
	})
}

func TestNoPrivateAddress(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "192.168.1.1", "::1", "169.254.1.1"} {
		_, e := subs.Pin(context.Background(), subs.Node{Host: host, Type: "vless", Port: 443, UUID: "11111111-2222-4333-8444-555555555555"})
		if e == nil {
			t.Fatal("local target accepted")
		}
	}
}

func TestIssueCodes(t *testing.T) {
	w := issues{codes: make([]string, 3)}
	for _, s := range []string{"[TCP] dial node-1 (match IN-USER/private) error: x50", "9: certificate mismatch\n[TCP] dial node-0 (match) error: EOF\n", "[TCP] dial node-10 error: bad\n", strings.Repeat("x", 4500) + "[TCP] dial node-2 (match) error: TLS: bad\n"} {
		w.Write([]byte(s))
	}
	if w.codes[0] != "closed" || w.codes[1] != "certificate" || w.codes[2] != "" || len(w.pending) != 0 {
		t.Fatal("unsafe or unexpected diagnostic")
	}
}

func TestApproximation(t *testing.T) {
	for _, c := range []struct {
		in Result
		ms int
	}{{Result{MS: 1}, 1}, {Result{MS: 693}, 210}, {Result{MS: 724}, 219}, {Result{MS: 921}, 279}, {Result{Problem: Timeout}, 0}, {Result{MS: 315, Problem: Failed}, 0}} {
		if c.in.ApproxMS() != c.ms {
			t.Fatal("bad estimate", c)
		}
	}
}
