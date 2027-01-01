package web

import (
	"bytes"
	"context"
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

// Only a previously verified connection can authorize a wait. Preferences
// alone are never sufficient. Waiting survives a restart, a launch does not.
type bootWait struct {
	Failures        int   `json:"failures"`
	Waits           int   `json:"waits"`
	CatalogFailures int   `json:"catalogFailures,omitempty"`
	CatalogRetryAt  int64 `json:"catalogRetryAt,omitempty"`
}

type bootRecord struct {
	Boot   string     `json:"boot"`
	Client netip.Addr `json:"client,omitempty"`
	MAC    string     `json:"mac,omitempty"`
	Match  [32]byte   `json:"match"`
	Wait   *bootWait  `json:"wait,omitempty"`
	Bound  bool       `json:"bound,omitempty"`
}

// Do not copy credentials or routing lists into the marker. Bind the
// original client, subscription, profile and exact options to one bridge.
func (b *bootIdentity) record(id string, s *subs.Subscription, v *homeVPN, wait *bootWait) []byte {
	return b.encodeRecord(id, s, v, wait, wait == nil)
}

// Old active markers bind only the member ordinal. Keep reading their
// exact original format. Newly armed records also bind the referenced
// index in the immutable provider file, as saved WAN waits already do.
func (b *bootIdentity) encodeRecord(id string, s *subs.Subscription, v *homeVPN, wait *bootWait, bound bool) []byte {
	fields := []any{id, b.bridge, s.ID, s.Provider, s.Selected, v.network, v.tunClient, v.clientMAC}
	if s.Member != 0 {
		fields = append(fields, s.Member)
	}
	if wait != nil || bound {
		index := -1
		for _, p := range s.Profiles {
			if p.ID == s.Selected {
				if i, ok := memberIndex(p, s.Member); ok {
					index = i
				}
				break
			}
		}
		kind := "wan"
		if bound {
			kind = "active"
		}
		fields = append(fields, kind, wait, index, s.Kind, s.Format, s.NativeXray, s.SplitRU, s.ProviderRules)
	}
	payload, _ := json.Marshal(fields)
	data, _ := json.Marshal(bootRecord{id, v.tunClient, v.clientMAC, sha256.Sum256(payload), wait, bound})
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

var errBootStop = errors.New("Не удалось подтвердить отмену автозапуска на накопителе. При перезагрузке VPN может включиться. Проверьте накопитель и повторите отмену.")

func (a *app) disarmBoot() error {
	err := os.Remove(a.bootPath())
	if os.IsNotExist(err) && !a.bootStopPending {
		return nil
	}
	// If unlink succeeded but sync failed, a second ENOENT alone does
	// not prove durability. Retry the directory sync on explicit stop.
	if err != nil && !os.IsNotExist(err) || syncDirectory(a.dir) != nil {
		if !a.bootStopPending {
			a.rememberFault("Автозапуск", errBootStop.Error())
			a.record(errBootStop.Error())
		}
		a.bootStopPending = true
		return errDisk
	}
	a.bootStopPending = false
	return nil
}

// Called under the operation lock, after the core and both kernel gates
// passed their checks. Routine watchdog renewals do not write to USB.
func (a *app) armBoot(s *subs.Subscription, v *homeVPN) error {
	if a.boot == nil || a.vpn != v || v.network == nil || !v.network.AutoStart ||
		!v.ownsSelection(s) || !canProbe(s) ||
		v.link == nil || !v.link.Valid() || v.jobs == nil || !v.jobs.Alive() {
		return errBoot
	}
	return a.writeNetworkState(a.bootPath(), a.boot.record(a.boot.id, s, v, nil))
}

// Only called with the operation lock held, after the gates and core
// have been released. No file writes on subsequent failed WAN checks.
func (a *app) saveWANWait(v *homeVPN) error {
	if v.waitSaved || v.network == nil || !v.network.AutoStart || !v.reconnect || !v.network.Reconnect {
		return nil
	}
	return a.writeWait(v, 0, 0)
}

func (a *app) writeWait(v *homeVPN, failures int, retryAt int64) error {
	s := a.lib.Current()
	if a.boot == nil || a.vpn != v || v.stopped || v.link != nil || a.conn.core != nil ||
		v.network == nil || !v.network.AutoStart || !v.reconnect || !v.network.Reconnect ||
		v.jobs == nil || !v.jobs.Alive() || !canProbe(s) || !v.ownsSelection(s) ||
		v.failures >= maxAttempts || v.waits >= maxPrerequisites {
		return errBoot
	}
	w := &bootWait{Failures: v.failures, Waits: v.waits, CatalogFailures: failures, CatalogRetryAt: retryAt}
	if !w.validCatalog(s, time.Now()) {
		return errBoot
	}
	if err := a.writeNetworkState(a.bootPath(), a.boot.record(a.boot.id, s, v, w)); err != nil {
		return err
	}
	v.waitSaved = true
	return nil
}

// Called once, only on the normal router server with working LAN HTTPS.
// The existing cron callback owns the first attempt as well as later ones.
func (a *app) EnableBootResume() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.enableBootResume()
}

func (a *app) enableBootResume() error {
	id, bridge, err := a.trial.BootIdentity()
	if err != nil {
		return errBoot
	}
	a.boot = &bootIdentity{id, bridge}
	if a.cleanupPending {
		if err := a.disarmBoot(); err != nil {
			return err
		}
		return errBoot
	}
	if err := a.queueBoot(a.startChecks); err != nil {
		switch {
		case a.bootStopPending:
			a.conn.message = errBootStop.Error()
		case errors.Is(err, watchdog.ErrUnavailable):
			a.conn.message = "Планировщик защиты не запустился. Автозапуск отменён. Проверьте cron и запустите VPN вручную."
		case errors.Is(err, errMember), errors.Is(err, errAction):
			a.conn.message = "Сохранённый профиль или сервер недоступен. Проверьте подписку и выберите сервер вручную."
		default:
			a.conn.message = errBoot.Error()
		}
		a.rememberFault("Автозапуск", a.conn.message)
		a.record(a.conn.message)
		return err
	}
	return nil
}

type clockPolicy uint8

const (
	clockHTTPSOnly clockPolicy = iota // sharing failed or boot resume was not enabled
	clockRequireMarker
	clockAllowIdle
)

// Make the emergency stop available immediately when a record exists.
func (a *app) WaitForHomeClock(cause error, openHome func() error) error {
	return a.waitForHomeClock(cause, openHome, clockRequireMarker, scheduleClock)
}

// Without a saved run the boot grace period avoids starting cron for an
// ordinary NTP delay. Longer outages must not leave the LAN UI off until
// the next restart. Only the authenticated router service calls this.
func (a *app) WaitForHomeAfterGrace(cause error, openHome func() error, resume bool) error {
	policy := clockHTTPSOnly
	if resume {
		policy = clockAllowIdle
	}
	return a.waitForHomeClock(cause, openHome, policy, scheduleClock)
}

func scheduleClock(tick func(context.Context)) (checks, error) {
	return watchdog.StartMinute(tick)
}

func (a *app) waitForHomeClock(cause error, openHome func() error, policy clockPolicy, start func(func(context.Context)) (checks, error)) error {
	var early *earlyClockError
	if !errors.As(cause, &early) || openHome == nil {
		return errBoot
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closing || a.clockJob != nil || a.boot != nil || a.vpn != nil || a.conn.core != nil {
		return errBoot
	}
	hasRun := false
	if policy != clockHTTPSOnly && !a.cleanupPending && !a.bootStopPending {
		data, err := readPrivateFile(a.bootPath(), 1024)
		var record bootRecord
		hasRun = err == nil && json.Unmarshal(data, &record) == nil && record.Boot != ""
	}
	if !hasRun && policy == clockRequireMarker {
		return cause
	}
	failures := 0
	// No network request, key read or persistent write on a waiting tick.
	job, err := start(func(ctx context.Context) {
		if time.Now().Before(early.notBefore) {
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if ctx.Err() != nil || a.closing || a.clockJob == nil {
			return
		}
		// br0 can still be coming up after NTP. Reuse this minute job for
		// two retries. A stop between attempts clears clockRun permanently.
		openErr := openHome()
		if openErr != nil {
			failures++
			if failures < 3 {
				if failures == 1 && !a.cleanupPending && !a.bootStopPending {
					a.conn.message = "HTTPS пока недоступен. Повторим открытие через минуту. VPN выключен."
					a.record(a.conn.message)
				}
				return
			}
		}
		// Stop the clock schedule before starting the normal watchdog.
		a.clockJob.Close()
		a.clockJob = nil
		pending := a.clockRun
		a.clockRun = ""
		if openErr != nil {
			a.conn.message = "Не удалось открыть домашнюю HTTPS-панель после сверки времени. VPN не запускался."
			a.record(a.conn.message)
			return
		}
		if policy == clockHTTPSOnly {
			if !a.cleanupPending && !a.bootStopPending {
				a.conn.message = "HTTPS доступен. Автозапуск VPN недоступен."
			}
			return
		}
		if pending == "" {
			// No initial permission or --vpn-off cancelled it. A record
			// appearing during the wait cannot authorize a new connection.
			if id, bridge, err := a.trial.BootIdentity(); err == nil {
				a.boot = &bootIdentity{id, bridge}
			}
			if !a.cleanupPending && !a.bootStopPending {
				a.conn.message = "HTTPS доступен. VPN выключен."
			}
			return
		}
		a.conn.message = ""
		if err := a.enableBootResume(); err != nil {
			if a.conn.message == "" {
				a.conn.message = errBoot.Error()
				a.record(a.conn.message)
			}
		} else if a.vpn != nil {
			// A stop submitted while opening HTTPS still addresses this
			// pending run. The operation lock excludes the first cron tick.
			a.vpn.runID = pending
		}
	})
	if err != nil {
		return err
	}
	a.clockJob = job
	a.clockRun = ""
	if hasRun {
		a.clockRun = subs.ID()
		a.conn.message = "Ждём синхронизации времени перед запуском HTTPS и проверкой VPN."
	} else if !a.cleanupPending {
		a.conn.message = "Ждём синхронизации времени для HTTPS. VPN выключен."
	}
	a.record(a.conn.message)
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

func (a *app) queueBoot(start func(*homeVPN) (checks, error)) (err error) {
	if a.boot == nil || a.closing || a.cleanupPending || a.vpn != nil || a.conn.core != nil {
		return errBoot
	}
	data, err := readPrivateFile(a.bootPath(), 1024)
	if os.IsNotExist(err) {
		return nil
	}
	// Reject stale or broken records permanently. Each provider request
	// reserves a bounded attempt, consumed before any core startup.
	defer func() {
		if err != nil && a.disarmBoot() != nil {
			err = errDisk
		}
	}()
	var record bootRecord
	if err != nil || json.Unmarshal(data, &record) != nil || record.Boot == "" {
		return errBoot
	}
	s := a.lib.Current()
	if s == nil || !a.canTestTUN(s, s.Selected) {
		return errAction
	}
	found := false
	for _, p := range s.Profiles {
		if p.ID == s.Selected {
			_, found = memberIndex(p, s.Member)
			break
		}
	}
	if !found {
		return errMember
	}
	// Read the stored policy strictly, without the UI defaults.
	raw, err := readPrivateFile(a.networkFile(), 128<<10)
	var o networkOptions
	if err != nil || json.Unmarshal(raw, &o) != nil || !o.AutoStart || o.validate() != nil || !o.compatible(s) ||
		(o.Scope == "client") != record.Client.IsValid() || (o.Scope == "client") != (record.MAC != "") {
		return errBoot
	}
	v := &homeVPN{booting: true, network: &o, subscription: s.ID, profile: s.Selected,
		tunClient: record.Client, clientMAC: record.MAC, reconnect: o.Reconnect, memberAtLaunch: s.Member}
	v.initWAN()
	if record.Bound && record.Wait != nil || !bytes.Equal(data, a.boot.encodeRecord(record.Boot, s, v, record.Wait, record.Bound)) {
		return errBoot
	}
	if w := record.Wait; w != nil {
		if !o.Reconnect || w.Failures < 0 || w.Failures >= maxAttempts || w.Waits < 0 || w.Waits >= maxPrerequisites || !w.validCatalog(s, time.Now()) {
			return errBoot
		}
		v.failures, v.waits = w.Failures, w.Waits
		v.catalogFailures = w.CatalogFailures
		v.waitSaved = true
	} else if !o.Reconnect {
		// With automatic retries disabled the original single boot attempt
		// still requires a new router boot, never a service restart.
		if err := a.disarmBoot(); err != nil {
			return errDisk
		}
		if record.Boot == a.boot.id {
			return nil
		}
	} else if record.Boot == a.boot.id {
		// The panel may have stopped before its first outage check. An
		// ordinary online restart must not reconnect an active marker.
		v.checkOutage = true
	} else {
		// Keep the verified active marker until the first successful WAN
		// check. Its old boot ID remains valid across further restarts.
		v.waitSaved = true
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
	a.watchSchedule(v)
	a.conn.message = "Восстановление после перезапуска. Проверим интернет и выбранный сервер."
	if v.checkOutage {
		a.conn.message = "Панель перезапущена. Проверим, пропадал ли доступ в интернет."
	} else if v.catalogFailures > 0 {
		v.retryAt = v.retryAt.Add(max(0, time.Unix(record.Wait.CatalogRetryAt, 0).Sub(v.retryAt)))
		a.enterCatalogStandby(v)
		a.conn.message = catalogWaiting
	} else if record.Wait != nil {
		a.conn.message = "Ожидание интернета продолжено после перезапуска. Выбранный сервер сохранён."
	}
	a.record(a.conn.message)
	return nil
}
