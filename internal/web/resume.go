package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"beam2pk/internal/subs"
	"beam2pk/internal/watchdog"
)

var errBoot = errors.New("Автозапуск недоступен. Проверьте домашнюю сеть и хранилище панели.")

type bootIdentity struct{ id, bridge string }

// This is a one-use record of an actual running connection. network.json
// alone is only a set of preferences and can never request an activation.
type bootRecord struct {
	Boot   string     `json:"boot"`
	Client netip.Addr `json:"client,omitempty"`
	MAC    string     `json:"mac,omitempty"`
	Match  [32]byte   `json:"match"`
}

// Do not copy credentials or routing lists into the marker. Bind the
// original client, subscription, profile and exact options to one bridge.
func (b *bootIdentity) record(id string, s *subs.Subscription, v *homeVPN) []byte {
	payload, _ := json.Marshal([]any{id, b.bridge, s.ID, s.Provider, s.Selected, v.network, v.tunClient, v.clientMAC})
	data, _ := json.Marshal(bootRecord{id, v.tunClient, v.clientMAC, sha256.Sum256(payload)})
	return data
}

func (a *app) bootPath() string { return filepath.Join(a.dir, "vpn-resume.json") }

func syncDirectory(dir string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (a *app) disarmBoot() error {
	if err := os.Remove(a.bootPath()); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return errDisk
	}
	return syncDirectory(a.dir)
}

// Called under the operation lock, after the core and both kernel gates
// passed their checks. Routine watchdog renewals do not write to USB.
func (a *app) armBoot(s *subs.Subscription, v *homeVPN) error {
	if a.boot == nil || a.vpn != v || v.network == nil || !v.network.AutoStart ||
		s == nil || v.subscription != s.ID || v.profile != s.Selected || !canProbe(s) ||
		v.link == nil || !v.link.Valid() || v.jobs == nil || !v.jobs.Alive() {
		return errBoot
	}
	f, err := os.CreateTemp(a.dir, ".resume-*.tmp")
	if err != nil {
		return errDisk
	}
	defer os.Remove(f.Name())
	_, err = f.Write(a.boot.record(a.boot.id, s, v))
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || os.Rename(f.Name(), a.bootPath()) != nil || syncDirectory(a.dir) != nil {
		return errDisk
	}
	return nil
}

// Called once, only on the normal router server with working LAN HTTPS.
// The existing cron callback owns the first attempt as well as later ones.
func (a *app) EnableBootResume() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, bridge, err := a.trial.BootIdentity()
	if err != nil {
		return errBoot
	}
	a.boot = &bootIdentity{id, bridge}
	if err := a.queueBoot(a.startChecks); err != nil {
		a.conn.message = err.Error()
		a.record(err.Error())
		return err
	}
	return nil
}

func readPrivateFile(path string, maxSize int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxSize ||
		runtime.GOOS == "linux" && info.Mode().Perm()&0077 != 0 {
		return nil, errBoot
	}
	return os.ReadFile(path)
}

func (a *app) queueBoot(start func(*homeVPN) (checks, error)) error {
	if a.boot == nil || a.closing || a.vpn != nil || a.conn.core != nil {
		return errBoot
	}
	data, err := readPrivateFile(a.bootPath(), 1024)
	if os.IsNotExist(err) {
		return nil
	}
	// Consume before checking the network. A rejected or interrupted
	// attempt cannot turn into a delayed start on a later reboot.
	if a.disarmBoot() != nil {
		return errDisk
	}
	var record bootRecord
	if err != nil || json.Unmarshal(data, &record) != nil || record.Boot == "" {
		return errBoot
	}
	if record.Boot == a.boot.id {
		return nil
	}
	s := a.lib.Current()
	if s == nil || !a.canTestTUN(s, s.Selected) {
		return errAction
	}
	// Read the stored policy strictly, without the UI defaults.
	raw, err := readPrivateFile(filepath.Join(a.dir, "network.json"), 128<<10)
	var o networkOptions
	if err != nil || json.Unmarshal(raw, &o) != nil || !o.AutoStart || o.validate() != nil ||
		(o.Scope == "client") != record.Client.IsValid() || (o.Scope == "client") != (record.MAC != "") {
		return errBoot
	}
	v := &homeVPN{booting: true, network: &o, subscription: s.ID, profile: s.Selected,
		tunClient: record.Client, clientMAC: record.MAC, reconnect: o.Reconnect, direct: networkDirectOK}
	if !bytes.Equal(data, a.boot.record(record.Boot, s, v)) {
		return errBoot
	}
	job, err := start(v)
	if err != nil {
		return err
	}
	if !job.Alive() {
		job.Close()
		return watchdog.ErrUnavailable
	}
	v.jobs = job
	v.retryAt = time.Now()
	a.vpn = v
	a.conn.message = "Восстановление после перезагрузки. До проверки связи интернет работает напрямую."
	a.record(a.conn.message)
	return nil
}
