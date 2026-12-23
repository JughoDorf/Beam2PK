// Package watchdog uses one-shot invocations from an isolated Entware crontab.
// There is no polling loop. The UI and the browser are not the scheduler.
package watchdog

import (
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

func Call(socket string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 67*time.Second)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://localhost/watchdog", nil)
	res, e := tr.RoundTrip(req)
	if e != nil {
		return ErrUnavailable
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		return ErrUnavailable
	}
	return nil
}

func Start(tick func(context.Context), bootstrap bool) (*Schedule, error) {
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
	spool := filepath.Join(dir, "cron")
	if os.Mkdir(spool, 0700) != nil {
		return nil, ErrUnavailable
	}
	var tab strings.Builder
	cmd := "test -S " + socket + " && exec " + exe + " --watchdog --watch-socket " + socket
	for _, offset := range []int{0, 15, 30, 45} {
		fmt.Fprintf(&tab, "* * * * * /opt/bin/sleep %d; %s\n", offset, cmd)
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
	var checking atomic.Bool
	s.srv = &http.Server{ReadTimeout: 2 * time.Second, WriteTimeout: 65 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/watchdog" {
			http.NotFound(w, r)
			return
		}
		// During a reconnect the gates are down. Don't queue more attempts.
		if checking.CompareAndSwap(false, true) {
			defer checking.Store(false)
			tick(r.Context())
		}
		w.WriteHeader(204)
	})}
	go func() { cron.Wait(); close(s.done) }()
	go s.srv.Serve(ln)
	ready = true
	// BusyBox only loads jobs at full minutes. Seed up to three one-shot
	// commands before its first boundary so the initial kernel lease is short too.
	if bootstrap {
		now := time.Now()
		for delay := 15; delay < 60-now.Second(); delay += 15 {
			seed := exec.CommandContext(ctx, "/opt/bin/sh", "-c", fmt.Sprintf("/opt/bin/sleep %d; %s", delay, cmd))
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
