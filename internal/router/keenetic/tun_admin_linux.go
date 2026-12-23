package keenetic

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// A root operator can arm one specific IP/MAC via SSH. Consume the private
// request before starting any network operation. Never trust a browser-supplied
// device or persist the target in settings.
func (t *Trial) AdminTUN(dir string) (*Trial, error) {
	path := filepath.Join(dir, ".tun-client.once")
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 64 {
		return nil, ErrPeer
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Nlink != 1 {
		return nil, ErrPeer
	}
	data, e := os.ReadFile(path)
	age := time.Since(info.ModTime())
	if e != nil || os.Remove(path) != nil || age < 0 || age > time.Minute {
		return nil, ErrPeer
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return nil, ErrPeer
	}
	ip, e := netip.ParseAddr(fields[0])
	if e != nil {
		return nil, ErrPeer
	}
	one, e := t.ForClient(ip)
	if e != nil {
		return nil, e
	}
	bound, e := one.ForTUN()
	if e != nil || bound.tunMAC != strings.ToLower(fields[1]) {
		return nil, ErrPeer
	}
	return bound, nil
}
