package keenetic

import (
	"beam2pk/internal/probe"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var ErrGuard = errors.New("Не удалось подтвердить защиту WireGuard. Проверьте вход раздачи до подключения получателя. Ключи сохранены.")

func uniqueShareRule(op stage) bool {
	return strings.Contains(op.add, " -I FORWARD 1 -i "+shareDev+" ") && !strings.Contains(op.add, " -d ") || strings.Contains(op.add, " -I POSTROUTING 1 -s "+shareCIDR+" ")
}

// Missing marker means the existing full-share policy. Errors reading
// metadata must never grant forwarded traffic access to the Hopper WAN.
func (s *Sharing) Guarded() bool {
	if s == nil || s.dir == "" {
		return false
	}
	_, err := os.Lstat(filepath.Join(s.dir, "share-smart"))
	return !os.IsNotExist(err)
}

func (s *Sharing) marker(on bool) error {
	path := filepath.Join(s.dir, "share-smart")
	if !on {
		if !sharePermission(path) {
			return ErrGuard
		}
		return os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = f.Sync()
	if f.Close() != nil {
		return ErrGuard
	}
	return err
}

// The caller also holds the panel's launch and settings locks. NDM uses
// the same file lock. Never modify a foreign interface or the key pair.
func (s *Sharing) SetGuard(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	release, e := shareLock(s.dir)
	if e != nil {
		return ErrGuard
	}
	defer release()
	peer, e := s.readPeer()
	if e != nil || peer.Public == "" || !s.owned() || !s.matches(peer) || probe.TUNUp() || s.ruleCheck(shareTUNAccept()) != errNoShareRule || shareCIDR != probe.SmartSource {
		return ErrGuard
	}
	if _, e := s.currentWAN(); e != nil {
		return e
	}
	old := s.Guarded()
	if old == on {
		if s.restore() != nil || !s.linkUp() {
			return ErrGuard
		}
		return nil
	}
	if _, e = s.command("ip link set " + shareDev + " down"); e != nil {
		return ErrGuard
	}
	if s.marker(on) == nil && s.Guarded() == on && s.restore() == nil && s.linkUp() {
		return nil
	}
	s.command("ip link set " + shareDev + " down")
	// A failed transition must not expose the peer. Keep the guard, even
	// when an explicit attempt to go back to full sharing failed.
	if !s.Guarded() {
		_ = s.marker(true)
	}
	return ErrGuard
}
