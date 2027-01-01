// Package watchdog uses one-shot invocations from an isolated Entware crontab.
// There is no polling loop. The UI and the browser are not the scheduler.
package watchdog

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var ErrUnavailable = errors.New("Не удалось запустить защиту VPN. Проверьте Entware cron.")

type Schedule struct {
	dir    string
	srv    *http.Server
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// Done closes when the cron process exits, including an unexpected exit
// between two scheduled calls. No additional polling is required.
func (s *Schedule) Done() <-chan struct{} { return s.done }

func (s *Schedule) Alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}
func (s *Schedule) Close() {
	s.once.Do(func() {
		s.cancel()
		s.srv.Close()
		os.RemoveAll(s.dir)
	})
}

const wanIdleFile = "wan-idle"

// Only set after releasing the packet gates and stopping the core.
// The flag belongs to the private session in /tmp, never the USB data
// directory. Failure to create it leaves the regular jobs available.
func (s *Schedule) SetWANStandby(wait bool) error {
	if !s.Alive() || s.dir == "" {
		return ErrUnavailable
	}
	path := filepath.Join(s.dir, wanIdleFile)
	if wait {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			return ErrUnavailable
		}
	} else if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return ErrUnavailable
	}
	return nil
}

func Call(socket string) error {
	return call(socket, "/watchdog", 67*time.Second)
}

func NotifyFirewall(socket string) error {
	return call(socket, "/firewall", time.Second)
}

// Bound the time spent in the firmware callback independently of any
// outstanding HTTPS probe. A timeout is never a successful repair.
func SyncFirewall(socket string) error {
	return call(socket, "/firewall-sync", 2400*time.Millisecond)
}

func call(socket, path string, timeout time.Duration) error {
	// One local notification per process. No connection pool, transport
	// workers, redirects or retries. Dial, write and ACK share one budget.
	deadline := time.Now().Add(timeout)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("unix", socket)
	if err != nil {
		return ErrUnavailable
	}
	defer conn.Close()
	req, err := http.NewRequest(http.MethodPost, "http://localhost"+path, nil)
	if err != nil || conn.SetDeadline(deadline) != nil {
		return ErrUnavailable
	}
	req.Close = true
	if err := req.Write(conn); err != nil {
		return ErrUnavailable
	}
	// The private server only returns a short, bodyless acknowledgment.
	r := bufio.NewReaderSize(io.LimitReader(conn, 4096), 512)
	res, err := http.ReadResponse(r, req)
	if err != nil {
		return ErrUnavailable
	}
	if res.StatusCode != http.StatusNoContent {
		// Do not wait for an error body before exiting the cron process.
		conn.Close()
		res.Body.Close()
		return ErrUnavailable
	}
	res.Body.Close()
	return nil
}

func Start(tick func(context.Context), bootstrap bool) (*Schedule, error) {
	return StartWithFirewall(tick, nil, bootstrap)
}

// The one-shot caller only submits a notification. Release its process
// before work so the router does not keep a second copy of Go in memory.
func acknowledge(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusNoContent)
	_ = http.NewResponseController(w).Flush()
}

// The private Unix socket exists only during a protected session.
func control(ctx context.Context, tick, firewall func(context.Context)) http.Handler {
	var checking atomic.Bool
	var eventMu sync.Mutex
	queued := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/firewall" && firewall != nil {
			acknowledge(w)
			// A second table can disappear after its first check. Allow one
			// trailing notification, coalescing any further burst into it.
			select {
			case queued <- struct{}{}:
			default:
				return
			}
			eventMu.Lock()
			defer eventMu.Unlock()
			<-queued
			if ctx.Err() == nil {
				firewall(ctx)
			}
			return
		}
		if r.Method != "POST" || r.URL.Path != "/watchdog" {
			http.NotFound(w, r)
			return
		}
		if ctx.Err() != nil {
			http.Error(w, "Stopped", http.StatusServiceUnavailable)
			return
		}
		if !checking.CompareAndSwap(false, true) {
			acknowledge(w)
			return
		}
		defer checking.Store(false)
		acknowledge(w)
		// Once accepted, only the schedule and deadline own this check.
		// Exiting the cron client must never look like a network outage.
		check, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		if check.Err() == nil {
			tick(check)
		}
	})
}

func StartWithFirewall(tick, firewall func(context.Context), bootstrap bool) (*Schedule, error) {
	return startSchedule(tick, firewall, nil, bootstrap, false)
}

func StartWithSyncFirewall(tick, legacy func(context.Context), syncEvent func(context.Context) bool, bootstrap bool) (*Schedule, error) {
	return startSchedule(tick, legacy, syncEvent, bootstrap, false)
}

// Before the clock is usable there is no core, firewall or lease to renew.
// Avoid starting the three extra shells and sleeps every minute.
func StartMinute(tick func(context.Context)) (*Schedule, error) {
	return startSchedule(tick, nil, nil, false, true)
}

func startSchedule(tick, firewall func(context.Context), syncEvent func(context.Context) bool, bootstrap, minuteOnly bool) (*Schedule, error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil, ErrUnavailable
	}
	exe, e := os.Executable()
	if e != nil || !regexp.MustCompile("^[a-zA-Z0-9_./-]+$").MatchString(exe) {
		return nil, ErrUnavailable
	}
	dir, e := os.MkdirTemp("/tmp", "beam2pk-watch-")
	if e != nil {
		return nil, ErrUnavailable
	}
	ready := false
	defer func() {
		if !ready {
			os.RemoveAll(dir)
		}
	}()
	socket := filepath.Join(dir, "control")
	// Older running panels can use the optional one-shot NDM bridge. New
	// panels repair under the application lock and need no external writer.
	if firewall != nil {
		if err := os.WriteFile(filepath.Join(dir, "native-repair"), nil, 0600); err != nil {
			return nil, ErrUnavailable
		}
	}
	if syncEvent != nil {
		if err := os.WriteFile(filepath.Join(dir, "sync-repair"), nil, 0600); err != nil {
			return nil, ErrUnavailable
		}
	}
	spool := filepath.Join(dir, "cron")
	if os.Mkdir(spool, 0700) != nil {
		return nil, ErrUnavailable
	}
	var tab strings.Builder
	cmd := "test -S " + socket + " && exec " + exe + " --watchdog --watch-socket " + socket
	fmt.Fprintf(&tab, "* * * * * %s\n", cmd)
	// Always keep the minute job. Check the flag AFTER each sleep: the
	// minute callback may restore WAN and open a 32-second lease before
	// this same minute's +15s, +30s and +45s jobs wake up.
	offsetCmd := "test ! -f " + filepath.Join(dir, wanIdleFile) + " && " + cmd
	if !minuteOnly {
		for _, offset := range []int{15, 30, 45} {
			fmt.Fprintf(&tab, "* * * * * /opt/bin/sleep %d; %s\n", offset, offsetCmd)
		}
	}
	if os.WriteFile(filepath.Join(spool, "root"), []byte(tab.String()), 0600) != nil {
		return nil, ErrUnavailable
	}
	ln, e := net.Listen("unix", socket)
	if e != nil {
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithCancel(context.Background())
	cron := exec.CommandContext(ctx, "/opt/sbin/crond", "-f", "-c", spool, "-L", "/dev/null")
	cron.Dir = dir
	parentBound(cron)
	if cron.Start() != nil {
		cancel()
		ln.Close()
		return nil, ErrUnavailable
	}
	s := &Schedule{dir: dir, cancel: cancel, done: make(chan struct{})}
	handler := control(ctx, tick, firewall)
	if syncEvent != nil {
		handler = withSyncFirewall(ctx, handler, syncEvent)
	}
	s.srv = &http.Server{ReadTimeout: 2 * time.Second, WriteTimeout: 65 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096, Handler: handler}
	go func() {
		_ = cron.Wait()
		cancel()
		close(s.done)
		// During a long outage there may be no live core exit handler.
		// Always release the private listener and spool on cron exit.
		s.Close()
	}()
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// A live cron process with a dead control socket cannot protect us.
			cancel()
		}
	}()
	ready = true
	// BusyBox only loads jobs at full minutes. Seed up to three one-shot
	// commands before its first boundary so the initial kernel lease is short too.
	if bootstrap {
		now := time.Now()
		for delay := 15; delay < 60-now.Second(); delay += 15 {
			seed := exec.CommandContext(ctx, "/opt/bin/sh", "-c", fmt.Sprintf("/opt/bin/sleep %d; %s", delay, offsetCmd))
			seed.Dir = dir
			if seed.Start() != nil {
				s.Close()
				return nil, ErrUnavailable
			}
			go seed.Wait()
		}
	}
	return s, nil
}

func Verify() error {
	called := make(chan struct{}, 1)
	s, err := Start(func(context.Context) {
		select {
		case called <- struct{}{}:
		default:
		}
	}, false)
	if err != nil {
		return err
	}
	defer s.Close()
	select {
	case <-called:
		return nil
	case <-s.done:
		return ErrUnavailable
	case <-time.After(68 * time.Second):
		return ErrUnavailable
	}
}

// Emergency stop uses the loopback-only panel. No subscription or browser
// session is required and it cannot initiate an activation.
func Off(addr string) error {
	req, e := http.NewRequest("POST", "http://"+addr+"/api/action", strings.NewReader("{\"action\":\"stop\"}"))
	if e != nil {
		return e
	}
	req.Header.Set("X-Beam2PK", "1")
	req.Header.Set("Content-Type", "application/json")
	cl := http.Client{Timeout: 14 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := cl.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	io.Copy(io.Discard, res.Body)
	if res.StatusCode != 200 {
		return errors.New("Панель не подтвердила остановку")
	}
	return nil
}
