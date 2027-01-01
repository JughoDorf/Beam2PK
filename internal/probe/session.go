package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
	"go.yaml.in/yaml/v3"
)

var (
	ErrPort      = errors.New("Локальный порт прокси занят. Выберите другой порт, не останавливая чужую программу.")
	ErrAddress   = errors.New("Узел не удалось разрешить в публичный IP. Проверьте DNS и параметры профиля.")
	ErrAccess    = errors.New("Не получен HTTPS 204 через выбранный профиль. Доступ не подтверждён.")
	ErrOwnership = errors.New("Windows не позволила привязать процесс ядра к панели. Запуск отменён.")
)

type Session interface {
	Alive() bool
	Stop()
	Check(context.Context) Result
}

type process struct {
	region   routing.RegionSource
	pid      int
	mihomo   bool
	router   bool
	startBy  time.Time
	listener listenerKind
	done     chan struct{}
	cancel   context.CancelFunc
}

func (p *process) Alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}
func (p *process) Stop() { p.cancel(); <-p.done }

type localSession struct {
	egressPin     bool
	routes        *routeIndex
	profileDNS    bool
	udp           udpRelays
	preferBackup  atomic.Bool
	directTCP     []netip.Prefix
	controllerKey string
	*process
	runner   Runner
	address  string
	via      bool
	endpoint string
}

func (s *localSession) DirectRegion() routing.RegionSource {
	if s == nil || s.process == nil || !s.Alive() || !s.runner.Gateway || s.runner.LocalOnly {
		return routing.RegionSource{}
	}
	if s.runner.phoneTUN {
		return s.region.ForTUN()
	}
	return s.region
}

// Do not retain the subscription's route list, candidate map or pinning
// closure for the lifetime of the core. TLS tickets are private to this
// gateway session. Server ranking always uses independent cold requests.
func (r Runner) sessionRunner(address string, mihomo bool) Runner {
	r.Routing = RouteOptions{}
	r.ExcludeExit, r.pin, r.nativeCache = "", nil, nil
	if r.Gateway {
		if r.tlsConfig == nil {
			r.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			r.tlsConfig = r.tlsConfig.Clone()
		}
		r.tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(2)
	}
	r.healthProxy = &url.URL{Scheme: "http", Host: address}
	if r.Gateway && !mihomo {
		r.healthProxy.Scheme = "socks5"
	}
	r.healthClient = r.probeClient(r.healthProxy)
	return r
}

func (s *localSession) Check(ctx context.Context) Result {
	result := s.CheckHealth(ctx)
	if !s.Alive() {
		return result
	}
	return clarify(ctx, result, s.endpoint)
}

// Both managed gateways can bind their local listener before the exit is
// usable. Keep startup probes within the same budget as a health check.
// A diagnostic TCP dial must not consume the early retry window.
func (r Runner) checkLaunch(ctx context.Context, s *localSession, retryEarly bool) Result {
	if r.Gateway && !r.LocalOnly && (r.phoneTUN || r.scopedTProxy) && r.Routing.CheckSelection {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		retryEarly = true
	}
	start := time.Now()
	result := s.CheckHealth(ctx)
	if retryEarly && result.Problem == Failed && result.HTTPStatus == 0 && !result.ViaRelay &&
		time.Since(start) < 100*time.Millisecond && ctx.Err() == nil && s.Alive() {
		timer := time.NewTimer(150 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
			if ctx.Err() == nil && s.Alive() {
				// Exactly one extra request, through the same process,
				// endpoint and pinned exit, without another target race.
				result = s.runner.once(ctx, s.runner.healthProxy)
				result.ViaRelay = s.via
			}
		case <-ctx.Done():
		case <-s.Done():
		}
	}
	if ctx.Err() != nil {
		if result.Accessible() {
			return Result{Problem: Timeout, ViaRelay: s.via}
		}
		return result
	}
	if !s.Alive() {
		return result
	}
	return clarify(ctx, result, s.endpoint)
}

// Supervision needs an HTTPS verdict only. A second TCP dial cannot
// establish VPN access and would delay releasing the packet gates.
func (s *localSession) CheckHealth(ctx context.Context) Result {
	if !s.Alive() {
		return Result{Problem: Failed}
	}
	r := s.runner
	swapped := r.Gateway && s.preferBackup.Load() && r.alternate != ""
	if swapped {
		r.target, r.alternate = r.alternate, r.target
	}
	result := r.sessionHealth(ctx, r.healthProxy)
	if r.Gateway && result.Accessible() {
		// Keep the public marker relative to the original target order.
		result.Backup = result.Backup != swapped
		s.preferBackup.Store(result.Backup)
	}
	result.ViaRelay = s.via
	return result
}

// On a slow watchdog check let both sites use their normal TLS timeout,
// within the same overall deadline and through the same pinned exit.
// Short trials keep their sequential split. Batch measurements never use this.
func (r Runner) sessionHealth(parent context.Context, proxy *url.URL) Result {
	if proxy == nil || proxy.Host == "" {
		return Result{Problem: Invalid}
	}
	if parent.Err() != nil {
		return Result{Problem: Timeout}
	}
	deadline, timed := parent.Deadline()
	left := time.Until(deadline)
	if !r.Gateway || !timed || left > 8*time.Second || r.alternate == "" || r.alternate == r.target {
		return r.request(parent, proxy)
	}
	if left <= httpsAttemptLimit {
		return r.requestWithBudget(parent, proxy, left/2)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	backup := r
	backup.target = r.alternate
	done := make(chan Result, 1)
	// No second request on the normal fast path. For an 8 s check this
	// gives the preferred site a 2.5 s head start, not a 2.5 s timeout.
	timer := time.AfterFunc(max(2*time.Second, left-httpsAttemptLimit), func() {
		var other Result
		if ctx.Err() == nil {
			other = backup.once(ctx, proxy)
			if other.Accessible() {
				cancel()
			}
		}
		done <- other
	})
	first := r.once(ctx, proxy)
	retry := r.retryTarget(first) && parent.Err() == nil
	if timer.Stop() {
		if !retry {
			return first
		}
		return targetResult(first, backup.once(ctx, proxy))
	}
	// The callback already started. Join it even on cancellation. A hard
	// failure (such as an invalid certificate) is never treated as success.
	if !retry {
		cancel()
		<-done
		return first
	}
	return targetResult(first, <-done)
}

// The only long-running goroutine waits for the child exit. It does not poll.
func (r Runner) launch(startup, lifetime context.Context, data []byte, expires int64, report *issues) (*process, error) {
	dir, e := os.MkdirTemp("", "beam2pk-core-")
	if e != nil {
		return nil, ErrCore
	}
	var region routing.RegionSource
	if r.SplitRU && report == nil {
		rules := filepath.Join(filepath.Dir(r.executable), "rules")
		region, e = routing.StageForSession(rules, dir)
		if e == nil {
			e = startup.Err()
		}
		if e == nil {
			e = r.checkMihomoRanges(rules, region)
		}
		if e != nil {
			os.RemoveAll(dir)
			return nil, e
		}
	}
	p, err := runProcess(startup, lifetime, dir, r.executable, []string{"-d", dir, "-f", "-"}, data, expires, report, "")
	if err != nil {
		return nil, err
	}
	p.listener = mixedListener
	// Each startup attempt owns its own staged files. A rejected UDP
	// configuration cannot supply the source of the replacement process.
	if r.regionalGateway() && report == nil {
		p.region = region
	}
	if report != nil {
		p.listener = authenticatedHTTP
	}
	return p, nil
}

func routerCore(exe string) bool {
	name := filepath.Base(exe)
	return name == "b2core" || name == "b2xcore"
}

func runProcess(startup, lifetime context.Context, dir, exe string, args []string, data []byte, expires int64, report *issues, assets string) (*process, error) {
	if err := startup.Err(); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if expires > 0 {
		ctx, cancel = context.WithDeadline(lifetime, time.Unix(expires, 0))
	} else {
		ctx, cancel = context.WithCancel(lifetime)
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	// Bound lingering report pipes inherited by a child after core exit.
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = dir
	if report != nil {
		cmd.Stdout = report
		cmd.Stderr = report
	}
	procs, heap := 2, 48
	router := routerCore(exe)
	if router {
		plan := LaunchLimits()
		if plan.Low {
			cancel()
			os.RemoveAll(dir)
			return nil, ErrMemory
		}
		procs, heap = plan.Procs, plan.HeapMiB
	}
	cmd.Env = append(os.Environ(), "GOMAXPROCS="+strconv.Itoa(procs), "GOMEMLIMIT="+strconv.Itoa(heap)+"MiB", "GOGC=100")
	if assets != "" {
		cmd.Env = append(cmd.Env, "XRAY_LOCATION_ASSET="+assets, "XRAY_LOCATION_CONFIG="+dir)
	}
	hide(cmd)
	input, e := cmd.StdinPipe()
	if e != nil {
		cancel()
		os.RemoveAll(dir)
		return nil, ErrCore
	}
	// Writing a large config to a child that hasn't read stdin can block
	// before ready() is reached. Share one startup budget across both stages.
	start, finish := context.WithTimeout(startup, startupLimit)
	defer finish()
	detach := context.AfterFunc(start, cancel)
	defer detach()
	if cmd.Start() != nil {
		cancel()
		input.Close()
		os.RemoveAll(dir)
		return nil, ErrCore
	}
	release, e := own(cmd)
	if e != nil {
		cancel()
		input.Close()
		cmd.Wait()
		os.RemoveAll(dir)
		return nil, ErrOwnership
	}
	by, _ := start.Deadline()
	p := &process{pid: cmd.Process.Pid, mihomo: assets == "", router: router, startBy: by, done: make(chan struct{}), cancel: cancel}
	_, writeErr := input.Write(data)
	closeErr := input.Close()
	// A successful session must outlive the request that launched it.
	detached := detach()
	go func() {
		cmd.Wait()
		release()
		cancel()
		os.RemoveAll(dir)
		close(p.done)
	}()
	if !detached || start.Err() != nil {
		p.Stop()
		if err := startup.Err(); err != nil {
			return nil, err
		}
		return nil, ErrCoreSlow
	}
	if writeErr != nil || closeErr != nil {
		p.Stop()
		return nil, ErrCore
	}
	return p, nil
}

// Start never reuses or kills an existing listener. The request context controls
// startup only. The session then lives until Stop, child exit or subscription expiry.
func (r Runner) Start(ctx context.Context, n subs.Node, port int, expires int64) (Session, Result, error) {
	if !r.Installed() {
		return nil, Result{}, ErrCore
	}
	if expires > 0 && expires <= time.Now().Unix() {
		return nil, Result{}, subs.ErrExpired
	}
	c, stopDNS := context.WithTimeout(ctx, 3*time.Second)
	node, e := r.pinRoute(c, n)
	stopDNS()
	if e != nil {
		return nil, Result{}, ErrAddress
	}
	listener, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if e != nil {
		return nil, Result{}, ErrPort
	}
	address := listener.Addr().String()
	node.Name = "selected-vless"
	cfg := baseConfig([]subs.Node{node}, []string{"MATCH,selected-vless"})
	if r.Gateway && !r.LocalOnly {
		if err := r.mihomoPolicy(cfg); err != nil {
			listener.Close()
			return nil, Result{}, err
		}
	} else if r.SplitRU {
		if err := routing.Configure(cfg, r.target, r.alternate); err != nil {
			listener.Close()
			return nil, Result{}, err
		}
	}
	var key string
	if r.Gateway && !r.LocalOnly {
		if !node.UDP {
			listener.Close()
			return nil, Result{}, ErrProfile
		}
		if r.phoneTUN {
			configureMihomoTUN(cfg)
		} else {
			configureTrial(cfg)
		}
		if !controllerFree() || !r.phoneTUN && !transparentPortsFree() {
			listener.Close()
			return nil, Result{}, ErrGatewayPort
		}
		key = configureFallback(cfg, controllerAddress, r.target)
		if r.Routing.CheckSelection && !r.LocalOnly {
			cfg["rules"] = append([]string{"AND,((SRC-IP-CIDR,127.0.0.1/32),(DOMAIN," + egressHost + ")),selected-vless"}, cfg["rules"].([]string)...)
		}
		r.quicMihomo(cfg)
	}
	mixed := listener.Addr().(*net.TCPAddr).Port
	cfg["mixed-port"] = mixed
	ports := r.reserveUDP(mixed)
	listener.Close()
	p, ports, e := readyWithUDP(ctx, address, ports, func(start context.Context, relay udpRelays) (*process, error) {
		config := cfg
		if relay[0] != 0 {
			config = relay.mihomo(cfg)
		}
		data, err := yaml.Marshal(config)
		if err != nil {
			return nil, ErrCore
		}
		return r.launch(start, context.Background(), data, expires, nil)
	})
	if e != nil {
		if errors.Is(e, errRejected) {
			e = ErrCore
		}
		return nil, Result{}, e
	}
	s := &localSession{egressPin: r.Gateway && !r.LocalOnly && r.Routing.CheckSelection, udp: ports, controllerKey: key, process: p, runner: r.sessionRunner(address, p.mihomo), address: address, via: node.Via != nil, endpoint: net.JoinHostPort(node.Host, strconv.Itoa(node.Port))}
	// A 204 obtained before the interface has settled cannot certify TUN.
	// Run the gateway check once, after the address and MTU checks.
	if r.phoneTUN && !waitTUN(ctx, s) {
		s.Stop()
		return nil, Result{}, ErrTUN
	}
	test := r.checkLaunch(ctx, s, r.SplitRU)
	if ctx.Err() != nil || !test.Accessible() || !s.Alive() {
		s.Stop()
		return nil, test, ErrAccess
	}
	if r.Gateway && !r.LocalOnly {
		s.routes = indexMihomoRoutes(cfg)
	}
	return s, test, nil
}

func (r Runner) CheckRules() error {
	return routing.Stage(filepath.Join(filepath.Dir(r.executable), "rules"), "")
}

// Loopback listener. Only a separate, explicitly enabled LAN policy delivers packets.
const TrialPort = 17892

func configureTrial(cfg map[string]any) {
	cfg["listeners"] = []map[string]any{{"name": "home-trial", "type": "tproxy", "listen": "127.0.0.1", "port": TrialPort, "udp": true}}
}

func configureSniffer(cfg map[string]any) {
	cfg["sniffer"] = map[string]any{"enable": true, "parse-pure-ip": true, "override-destination": false,
		"sniff": map[string]any{"HTTP": map[string]any{"ports": []int{80}}, "TLS": map[string]any{"ports": []int{443}}, "QUIC": map[string]any{"ports": []int{443}}}}
}

// Validate the real core, staged rule files and local TCP/UDP listeners
// without opening a subscription, creating a VLESS node or touching LAN.
func (r Runner) TrialSelfTest(ctx context.Context) error {
	if !r.Gateway || !r.Installed() {
		return ErrCore
	}
	cfg := baseConfig(nil, nil)
	if err := routing.Configure(cfg, r.target, r.alternate); err != nil {
		return err
	}
	rules := cfg["rules"].([]string)
	for i, line := range rules {
		rules[i] = strings.ReplaceAll(line, "selected-vless", "REJECT")
	}
	port := TrialPort
	if r.LocalOnly {
		ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			return ErrPort
		}
		port = ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		cfg["mixed-port"] = port
	} else {
		if !transparentPortsFree() {
			return ErrGatewayPort
		}
		configureTrial(cfg)
		configureSniffer(cfg)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return ErrCore
	}
	p, err := r.launch(ctx, ctx, data, 0, nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if !r.LocalOnly {
		p.listener = transparentListener
	}
	return p.ready(ctx, address)
}
