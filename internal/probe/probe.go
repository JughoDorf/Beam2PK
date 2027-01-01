// Package probe manages isolated, loopback-only Mihomo tests and proxy sessions.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"beam2pk/internal/subs"
	"go.yaml.in/yaml/v3"
)

const endpoint = "https://www.gstatic.com/generate_204"
const secondEndpoint = "https://cp.cloudflare.com/generate_204"
const httpsAttemptLimit = 5500 * time.Millisecond
const workers = 4
const batchSize = 32
const (
	Timeout    = "timeout"
	Failed     = "failed"
	Invalid    = "invalid"
	Resolve    = "resolve"
	Unexpected = "unexpected"
)

var ErrCore = errors.New("Не удалось запустить локальное ядро Mihomo. Проверьте файл рядом с Beam2PK.")
var errRejected = errors.New("core exited before opening its listener")

type Result struct {
	Omitted    int
	MS         int
	Problem    string
	HTTPStatus int
	Backup     bool
	ViaRelay   bool
}

// Accessible requires an authenticated HTTPS response through the tested lane.
// A TCP connection, an open local listener or a latency alone is insufficient.
func (r Result) Accessible() bool {
	return r.MS > 0 && r.Problem == "" && r.HTTPStatus == http.StatusNoContent
}

// A secondary, bounded TCP attempt can clarify a failed tunnel check. It
// never upgrades a result and is never made to a relayed destination.
func clarify(ctx context.Context, v Result, address string) Result {
	if ctx.Err() != nil || address == "" || v.ViaRelay || (v.Problem != Timeout && v.Problem != Failed) {
		return v
	}
	d := net.Dialer{Timeout: 1500 * time.Millisecond}
	c, e := d.DialContext(ctx, "tcp", address)
	if e == nil {
		c.Close()
		return v
	}
	if ctx.Err() != nil {
		return v
	}
	var ne net.Error
	if errors.As(e, &ne) && ne.Timeout() {
		v.Problem = "tcpTimeout"
	} else if errors.Is(e, syscall.ECONNREFUSED) {
		v.Problem = "refused"
	}
	return v
}

type Runner struct {
	Routing                       RouteOptions
	ExcludeExit                   string
	phoneTUN                      bool
	scopedTProxy                  bool
	LocalOnly                     bool
	concurrency                   int
	nativeCache                   map[nativeKey]Result
	assets                        string
	SplitRU                       bool
	Gateway                       bool
	executable, target, alternate string
	tlsConfig                     *tls.Config
	healthProxy                   *url.URL
	healthClient                  *http.Client
	pin                           func(context.Context, subs.Node) (subs.Node, error)
}

func Local() Runner {
	exe, _ := os.Executable()
	name := "mihomo"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return Runner{executable: filepath.Join(filepath.Dir(exe), name), target: endpoint, alternate: secondEndpoint, pin: subs.Pin}
}

// GatewayRunner uses a separate binary so XKeen cannot take ownership of a
// temporary lab session by matching the production process name.
func GatewayRunner() Runner {
	r := Local()
	r.executable = filepath.Join(filepath.Dir(r.executable), "b2core")
	r.SplitRU = true
	r.Gateway = true
	return r
}

// WithEndpointDNS is for the single verified, pinned home exit only.
// sessionRunner discards this binding after launch.
func (r Runner) WithEndpointDNS(dns *subs.EndpointDNS) Runner {
	if dns != nil && r.Gateway && !r.LocalOnly {
		r.pin = dns.Pin
	}
	return r
}

func parallelLimit(ctx context.Context, size, limit int, fn func(int)) {
	if limit < 1 {
		limit = workers
	}
	if limit == 1 || size == 1 {
		for i := 0; i < size && ctx.Err() == nil; i++ {
			fn(i)
		}
		return
	}
	var wg sync.WaitGroup
	work := make(chan int)
	for range min(limit, size) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				if ctx.Err() == nil {
					fn(i)
				}
			}
		}()
	}
	for i := range size {
		if ctx.Err() != nil {
			break
		}
		work <- i
	}
	close(work)
	wg.Wait()
}

func (r Runner) Installed() bool {
	f, e := os.Stat(r.executable)
	return e == nil && f.Mode().IsRegular() && f.Size() > 0 &&
		(runtime.GOOS != "linux" || !r.Gateway || f.Mode().Perm()&0111 != 0)
}
func (r Runner) Measure(ctx context.Context, input []subs.Node) ([]Result, error) {
	if !r.Installed() {
		return nil, ErrCore
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	width := batchSize
	if r.Gateway {
		plan := LaunchLimits()
		if plan.Low {
			return nil, ErrMemory
		}
		r.concurrency, width = plan.Workers, plan.Batch
	}
	results := make([]Result, len(input))
	for i := range results {
		results[i].Problem = "notMeasured"
	}
	for start := 0; start < len(input) && ctx.Err() == nil; start += width {
		end := min(len(input), start+width)
		part := input[start:end]
		prepared := make([]subs.Node, len(part))
		parallelLimit(ctx, len(part), r.concurrency, func(i int) {
			c, stop := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer stop()
			n, err := r.pinRoute(c, part[i])
			if err != nil {
				results[start+i].Problem = Resolve
				if errors.Is(err, subs.ErrAddress) {
					results[start+i].Problem = "address"
				}
				if errors.Is(err, subs.ErrFormat) {
					results[start+i].Problem = Invalid
				}
				return
			}
			prepared[i] = n
		})
		var nodes []subs.Node
		var slots []int
		for i, node := range prepared {
			if node.Host != "" {
				nodes = append(nodes, node)
				slots = append(slots, start+i)
			}
		}
		if len(nodes) == 0 || ctx.Err() != nil {
			continue
		}
		budget := 12
		if err := r.isolate(ctx, nodes, slots, results, &budget); err != nil && ctx.Err() == nil {
			return nil, err
		}
	}
	return results, nil
}

// A single rejected configuration must not mask every other profile in the batch.
// Retry only a startup failure, never an actual connection attempt.
func (r Runner) isolate(ctx context.Context, nodes []subs.Node, slots []int, out []Result, budget *int) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if *budget > 0 {
		*budget--
		if err := r.batch(ctx, nodes, slots, out); !errors.Is(err, errRejected) {
			return err
		}
		if mid := len(nodes) / 2; mid > 0 {
			if err := r.isolate(ctx, nodes[:mid], slots[:mid], out, budget); err != nil {
				return err
			}
			return r.isolate(ctx, nodes[mid:], slots[mid:], out, budget)
		}
	}
	for _, i := range slots {
		out[i] = Result{Problem: Invalid}
	}
	return nil
}

type lane struct{ user, password string }

func config(nodes []subs.Node, port int) ([]byte, []lane, error) {
	lanes := make([]lane, len(nodes))
	var auth, rules []string
	for i := range nodes {
		nodes[i].Name = "node-" + strconv.Itoa(i)
		l := lane{subs.ID(), subs.ID()}
		lanes[i] = l
		auth = append(auth, l.user+":"+l.password)
		rules = append(rules, "IN-USER,"+l.user+","+nodes[i].Name)
	}
	// Any connection without an exact match is rejected. No direct or fallback route.
	cfg := baseConfig(nodes, append(rules, "MATCH,REJECT"))
	cfg["log-level"] = "warning"
	cfg["port"] = port
	cfg["authentication"] = auth
	cfg["skip-auth-prefixes"] = []string{}
	buf, err := yaml.Marshal(cfg)
	return buf, lanes, err
}

func (r Runner) pinRoute(ctx context.Context, n subs.Node) (subs.Node, error) {
	via := n.Via
	n.Via = nil
	exit, e := r.pin(ctx, n)
	if e != nil || via == nil {
		return exit, e
	}
	if via.Via != nil {
		return subs.Node{}, subs.ErrFormat
	}
	entry, e := r.pin(ctx, *via)
	if e != nil {
		return subs.Node{}, e
	}
	if entry.Host == exit.Host && entry.Port == exit.Port {
		return subs.Node{}, subs.ErrFormat
	}
	exit.Via = &entry
	return exit, nil
}

// Only the final outbound appears in the routing rules. A failed exit must
// never silently send the request through the entry alone.
type coreNode subs.Node
type outboundSpec struct {
	Node   coreNode `yaml:",inline"`
	Dialer string   `yaml:"dialer-proxy,omitempty"`
}

func renderNodes(nodes []subs.Node) []outboundSpec {
	out := make([]outboundSpec, 0, len(nodes))
	for i, n := range nodes {
		spec := outboundSpec{Node: coreNode(n)}
		if n.Via != nil {
			entry := *n.Via
			entry.Name = "entry-" + strconv.Itoa(i)
			spec.Dialer = entry.Name
			out = append(out, outboundSpec{Node: coreNode(entry)})
		}
		out = append(out, spec)
	}
	return out
}

func baseConfig(nodes []subs.Node, rules []string) map[string]any {
	return map[string]any{
		"allow-lan": false, "bind-address": "127.0.0.1", "mode": "rule",
		"log-level": "silent", "tcp-concurrent": false, "find-process-mode": "off",
		"profile": map[string]bool{"store-selected": false, "store-fake-ip": false},
		"tun":     map[string]bool{"enable": false}, "dns": map[string]bool{"enable": false},
		"sniffer": map[string]bool{"enable": false}, "proxies": renderNodes(nodes), "rules": rules,
	}
}

func (r Runner) batch(ctx context.Context, nodes []subs.Node, slots []int, out []Result) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return ErrCore
	}
	port := listener.Addr().(*net.TCPAddr).Port
	address := listener.Addr().String()
	data, lanes, err := config(nodes, port)
	listener.Close()
	if err != nil {
		return ErrCore
	}
	report := &issues{codes: make([]string, len(nodes))}
	p, err := r.launch(ctx, ctx, data, 0, report)
	if err != nil {
		return err
	}
	if err = p.ready(ctx, address); err != nil {
		p.Stop()
		return err
	}
	testBatch := func() {
		parallelLimit(ctx, len(lanes), r.concurrency, func(i int) {
			measureCtx := ctx
			if r.Gateway && len(lanes) > 1 {
				deadline, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				measureCtx = deadline
			}
			out[slots[i]] = r.test(measureCtx, address, lanes[i])
			out[slots[i]].ViaRelay = nodes[i].Via != nil
		})
	}
	started := time.Now()
	testBatch()
	// A bound local port can precede the HTTP handler during a cold launch.
	// Retry once in the same process, only if every lane failed immediately.
	if time.Since(started) < 200*time.Millisecond && ctx.Err() == nil && p.Alive() && coldBatch(slots, out) {
		select {
		case <-ctx.Done():
		case <-p.done:
		case <-time.After(180 * time.Millisecond):
			testBatch()
		}
	}
	p.Stop() // Wait also joins the command output copier.
	for i, reason := range report.codes {
		if reason != "" && (out[slots[i]].Problem == Failed || out[slots[i]].Problem == Timeout) {
			out[slots[i]].Problem = reason
		}
	}
	return nil
}

func (r Runner) test(ctx context.Context, address string, l lane) Result {
	proxy := &url.URL{Scheme: "http", Host: address, User: url.UserPassword(l.user, l.password)}
	return r.request(ctx, proxy)
}

// Both targets use the same local proxy and the same authenticated lane.
// A refusal from a single test site should not invalidate the whole profile.
func (r Runner) request(ctx context.Context, proxy *url.URL) Result {
	return r.requestWithBudget(ctx, proxy, 0)
}

func (r Runner) requestWithBudget(ctx context.Context, proxy *url.URL, firstLimit time.Duration) Result {
	if proxy == nil || proxy.Host == "" {
		return Result{Problem: Invalid}
	}
	backup := r.alternate != "" && r.alternate != r.target
	firstCtx := ctx
	if backup && firstLimit > 0 {
		var cancel context.CancelFunc
		firstCtx, cancel = context.WithTimeout(ctx, firstLimit)
		defer cancel()
	}
	first := r.once(firstCtx, proxy)
	if !backup || ctx.Err() != nil || !r.retryTarget(first) {
		return first
	}
	r.target = r.alternate
	return targetResult(first, r.once(ctx, proxy))
}

func (r Runner) retryTarget(first Result) bool {
	return first.Problem == Unexpected || r.Gateway && (first.Problem == Failed || first.Problem == Timeout)
}

func targetResult(first, other Result) Result {
	if other.Accessible() {
		other.Backup = true
		return other
	}
	// A fast transport error followed by a TLS/HTTP rejection is not a
	// cold listener. Keep the explicit failure visible to launch checks.
	if other.Problem == "targetcert" || first.Problem == Failed && other.Problem == Unexpected {
		return other
	}
	return first
}

// ApproxMS is a display estimate using the documented INCY Ping convention.
// Ranking, validation and the raw HTTPS measurement always use MS.
func (r Result) ApproxMS() int {
	if r.MS <= 0 || r.Problem != "" {
		return 0
	}
	return max(1, (r.MS*10+16)/33)
}

func (r Runner) probeClient(proxy *url.URL) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxy), TLSClientConfig: r.tlsConfig,
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384,
			ReadBufferSize: 1024, WriteBufferSize: 512,
		},
		Timeout:       httpsAttemptLimit,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (r Runner) once(ctx context.Context, proxy *url.URL) Result {
	if proxy == nil || proxy.Host == "" {
		return Result{Problem: Invalid}
	}
	// Reuse transport configuration only for this exact session endpoint.
	// No sockets or verdicts are reused. Batch lanes have distinct proxies.
	c := r.healthClient
	if c == nil || proxy != r.healthProxy {
		c = r.probeClient(proxy)
		defer c.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", r.target, nil)
	if err != nil || req.URL.Scheme != "https" {
		return Result{Problem: Invalid}
	}
	start := time.Now()
	resp, err := c.Do(req)
	delay := max(1, int(time.Since(start).Milliseconds()))
	if err != nil {
		var cert *tls.CertificateVerificationError
		if errors.As(err, &cert) {
			return Result{Problem: "targetcert"}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return Result{Problem: Timeout}
		}
		return Result{Problem: Failed}
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || resp.TLS == nil {
		return Result{Problem: Unexpected, HTTPStatus: resp.StatusCode}
	}
	return Result{MS: delay, HTTPStatus: resp.StatusCode}
}

func coldBatch(slots []int, out []Result) bool {
	for _, slot := range slots {
		r := out[slot]
		if r.Problem != Failed || r.HTTPStatus != 0 || r.MS != 0 {
			return false
		}
	}
	return len(slots) > 0
}
