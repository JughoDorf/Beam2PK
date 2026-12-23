package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
	"go.yaml.in/yaml/v3"
)

var (
	ErrPort      = errors.New("Локальный порт прокси занят. Выберите другой порт, не останавливая чужую программу.")
	ErrAddress   = errors.New("Узел не удалось разрешить в публичный IP. Проверьте DNS и параметры профиля.")
	ErrAccess    = errors.New("Не получен HTTPS 204 через выбранный профиль. Прокси остановлен.")
	ErrOwnership = errors.New("Windows не позволила привязать процесс ядра к панели. Запуск отменён.")
)

type Session interface {
	Alive() bool
	Stop()
	Check(context.Context) Result
}

type process struct {
	pid    int
	mihomo bool
	lab    bool
	done   chan struct{}
	cancel context.CancelFunc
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
	directTCP     []netip.Prefix
	controllerKey string
	*process
	runner   Runner
	address  string
	via      bool
	endpoint string
}

func (s *localSession) Check(ctx context.Context) Result {
	if !s.Alive() {
		return Result{Problem: Failed}
	}
	proxy := &url.URL{Scheme: "http", Host: s.address}
	if s.runner.Gateway && !s.mihomo {
		proxy.Scheme = "socks5"
	}
	// A timed trial has only four seconds per check. Reserve time for a
	// second HTTPS target without doubling simultaneous VPN connections.
	var firstLimit time.Duration
	if deadline, ok := ctx.Deadline(); ok && s.runner.Gateway {
		if left := time.Until(deadline); left > 0 && left < 7*time.Second {
			firstLimit = left / 2
		}
	}
	result := s.runner.requestWithBudget(ctx, proxy, firstLimit)
	result.ViaRelay = s.via
	return clarify(ctx, result, s.endpoint)
}

// The only long-running goroutine waits for the child exit. It does not poll.
func (r Runner) launch(parent context.Context, data []byte, expires int64, report *issues) (*process, error) {
	dir, e := os.MkdirTemp("", "beam2pk-core-")
	if e != nil {
		return nil, ErrCore
	}
	if r.SplitRU && report == nil {
		if e := routing.Stage(filepath.Join(filepath.Dir(r.executable), "rules"), dir); e != nil {
			os.RemoveAll(dir)
			return nil, e
		}
	}
	return runProcess(parent, dir, r.executable, []string{"-d", dir, "-f", "-"}, data, expires, report, "")
}

func runProcess(parent context.Context, dir, exe string, args []string, data []byte, expires int64, report *issues, assets string) (*process, error) {
	var ctx context.Context
	var cancel context.CancelFunc
	if expires > 0 {
		ctx, cancel = context.WithDeadline(parent, time.Unix(expires, 0))
	} else {
		ctx, cancel = context.WithCancel(parent)
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = dir
	if report != nil {
		cmd.Stdout = report
		cmd.Stderr = report
	}
	procs, heap := 2, 48
	if filepath.Base(exe) == "b2core" || filepath.Base(exe) == "b2xcore" {
		plan := Resources()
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
	p := &process{pid: cmd.Process.Pid, mihomo: assets == "", lab: filepath.Base(exe) == "b2core", done: make(chan struct{}), cancel: cancel}
	_, writeErr := input.Write(data)
	input.Close()
	go func() {
		cmd.Wait()
		release()
		cancel()
		os.RemoveAll(dir)
		close(p.done)
	}()
	if writeErr != nil {
		p.Stop()
		return nil, ErrCore
	}
	return p, nil
}

func (p *process) ready(ctx context.Context, address string) error {
	limit := 6 * time.Second
	delay := 35 * time.Millisecond
	if p.lab {
		limit = 15 * time.Second
		delay = 90 * time.Millisecond
	}
	until := time.NewTimer(limit)
	defer until.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.done:
			return errRejected
		case <-until.C:
			return ErrCore
		case <-time.After(delay):
			c, e := net.DialTimeout("tcp4", address, 90*time.Millisecond)
			if e == nil {
				c.Close()
				// Mihomo can bind the socket before it accepts application traffic.
				// Wait only on startup and only for this process, without a second network request.
				if p.mihomo {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-p.done:
						return errRejected
					case <-time.After(100 * time.Millisecond):
					}
				}
				return nil
			}
		}
	}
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
	if r.SplitRU || (r.Gateway && !r.LocalOnly) {
		configure := routing.ConfigureVPN
		if r.SplitRU {
			configure = routing.Configure
		}
		if err := configure(cfg, r.target, r.alternate); err != nil {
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
		configureTrial(cfg)
		if !gatewayPortsFree() {
			listener.Close()
			return nil, Result{}, ErrGatewayPort
		}
		key = configureFallback(cfg, controllerAddress, r.target)
	}
	cfg["mixed-port"] = listener.Addr().(*net.TCPAddr).Port
	data, e := yaml.Marshal(cfg)
	listener.Close()
	if e != nil {
		return nil, Result{}, ErrCore
	}
	p, e := r.launch(context.Background(), data, expires, nil)
	if e != nil {
		return nil, Result{}, e
	}
	s := &localSession{controllerKey: key, process: p, runner: r, address: address, via: node.Via != nil, endpoint: net.JoinHostPort(node.Host, strconv.Itoa(node.Port))}
	if e = p.ready(ctx, address); e != nil {
		s.Stop()
		return nil, Result{}, ErrCore
	}
	// The listener can accept TCP before the local MRS providers finish loading.
	// Retry a single early transport failure, never a TLS or HTTP rejection.
	started := time.Now()
	test := s.Check(ctx)
	if r.SplitRU && test.Problem == Failed && time.Since(started) < 100*time.Millisecond {
		select {
		case <-time.After(150 * time.Millisecond):
			test = s.Check(ctx)
		case <-ctx.Done():
		case <-p.done:
		}
	}
	if ctx.Err() != nil || !test.Accessible() || !s.Alive() {
		s.Stop()
		return nil, test, ErrAccess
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
		configureTrial(cfg)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return ErrCore
	}
	p, err := r.launch(ctx, data, 0, nil)
	if err != nil {
		return err
	}
	defer p.Stop()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if p.ready(ctx, address) != nil || !p.Alive() {
		return ErrCore
	}
	if r.LocalOnly {
		return nil
	}
	// A UDP bind should now conflict with the specific loopback listener.
	u, err := net.ListenPacket("udp4", address)
	if err == nil {
		u.Close()
		return ErrCore
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		return ErrCore
	}
	return nil
}
