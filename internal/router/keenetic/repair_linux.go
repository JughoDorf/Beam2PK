package keenetic

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"beam2pk/internal/probe"
	"golang.org/x/sys/unix"
)

// Compatibility bridge for updating the NDM hook without replacing or
// restarting the panel which owns the current core. No persistent worker.
func RepairHomeEvent(socket string, checkOnly bool) (int, error) {
	if os.Geteuid() != 0 || !regexp.MustCompile("^/tmp/beam2pk-watch-[0-9]+/control$").MatchString(socket) {
		return 0, ErrConflict
	}
	dir := filepath.Dir(socket)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return 0, ErrConflict
	}
	lock, err := os.Open(dir)
	if err != nil {
		return 0, ErrConflict
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return 0, ErrConflict
	}
	if _, err := os.Lstat(filepath.Join(dir, "native-repair")); !os.IsNotExist(err) {
		return 0, ErrConflict
	}
	sock, err := os.Lstat(socket)
	if err != nil || sock.Mode()&os.ModeSocket == 0 {
		return 0, ErrConflict
	}
	exe, err := os.Executable()
	if err != nil {
		return 0, ErrConflict
	}
	base := filepath.Dir(exe)
	owner, err := panelOwner(socket, filepath.Join(base, "beam2pk"))
	if err != nil {
		return 0, ErrConflict
	}
	nic, err := net.InterfaceByName(probe.TUNName)
	if err != nil || !probe.TUNUp() {
		return 0, ErrConflict
	}
	opts := filepath.Join(base, "data", "network.json")
	st, e := os.Lstat(opts)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 128<<10 || st.Mode().Perm()&0077 != 0 {
		return 0, ErrConflict
	}
	var cfg struct {
		Mode      string   `json:"mode"`
		Scope     string   `json:"scope"`
		Clients   []string `json:"clients"`
		Reconnect bool     `json:"reconnect"`
		Overlay   *Overlay `json:"overlay"`
	}
	raw, e := os.ReadFile(opts)
	if e != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Mode != "tun" || cfg.Scope != "home" || len(cfg.Clients) != 0 || !cfg.Reconnect {
		return 0, ErrConflict
	}
	tr, e := New()
	if e != nil {
		return 0, ErrConflict
	}
	tr.UseProfiles()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	tr, e = tr.Network(ctx, "tun", "home", nil, netip.Addr{})
	if e != nil {
		return 0, e
	}
	tr, e = tr.WithOverlay(cfg.Overlay)
	if e != nil {
		return 0, e
	}
	if fi, e := os.Lstat(filepath.Join(base, "data", "share-wan")); e == nil && fi.Mode().IsRegular() {
		tr.sharing = true
	} else if !os.IsNotExist(e) {
		return 0, ErrConflict
	}
	tr.run = func(cmd string) (string, error) { return executeContext(ctx, cmd) }
	sameSession := func() bool {
		current, e := os.Lstat(socket)
		if e != nil || !os.SameFile(current, sock) || !owner() || ctx.Err() != nil {
			return false
		}
		actual, e := net.InterfaceByName(probe.TUNName)
		return e == nil && actual.Index == nic.Index && tr.tunReady()
	}
	start := time.Now()
	// Most NDM events are unrelated. Only inspect the full capture if an
	// output is missing, or when explicitly validating a new installation.
	if !checkOnly {
		missing, e := tr.missingOutputs()
		if e != nil || len(missing) == 0 {
			return 0, e
		}
	}
	n, e := tr.repairOutputs(checkOnly, sameSession)
	if !checkOnly && sameSession() {
		// A single, bounded receipt in the root-only tmpfs session. No history,
		// profile details or flash writes. Removed by the existing watchdog.
		name := "repair-last"
		if e != nil {
			name = "repair-failed"
		}
		if f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_TRUNC|unix.O_NOFOLLOW, 0600); err == nil {
			fmt.Fprintf(f, "utc=%d ifindex=%d added=%d ms=%d\n", time.Now().Unix(), nic.Index, n, time.Since(start).Milliseconds())
			f.Close()
		}
	}
	return n, e
}

// Authenticate the live listener, not a stale socket file or a socket
// created by a different user. Send no request to the panel.
func panelOwner(socket, executable string) (func() bool, error) {
	conn, e := net.DialTimeout("unix", socket, 150*time.Millisecond)
	if e != nil {
		return nil, ErrConflict
	}
	defer conn.Close()
	raw, e := conn.(*net.UnixConn).SyscallConn()
	if e != nil {
		return nil, ErrConflict
	}
	var peer *unix.Ucred
	if raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || peer == nil || peer.Uid != 0 || peer.Pid < 2 {
		return nil, ErrConflict
	}
	path := "/proc/" + strconv.Itoa(int(peer.Pid)) + "/exe"
	expected, e := os.Stat(executable)
	if e != nil || !expected.Mode().IsRegular() {
		return nil, ErrConflict
	}
	alive := func() bool { fi, err := os.Stat(path); return err == nil && os.SameFile(fi, expected) }
	if !alive() {
		return nil, ErrConflict
	}
	return alive, nil
}
