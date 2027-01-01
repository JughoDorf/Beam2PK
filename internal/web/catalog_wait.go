package web

import (
	"errors"
	"time"

	"beam2pk/internal/subs"
)

const (
	maxCatalogChecks = 10
	catalogWaiting   = "Ждём сервис подписки. VPN выключен, трафик идёт напрямую. Повторим проверку для выбранного сервера."
	catalogStop      = "Сервис подписки не ответил после 10 проверок. VPN выключен, трафик идёт напрямую. Проверьте подписку и запустите VPN вручную."
)

// Only a transient error observed while fetching a fresh catalog may
// enter this branch. Core DNS, local storage and identity checks must
// keep their own budgets and errors, even with the same underlying cause.
type catalogUnavailable struct{ error }

func (e *catalogUnavailable) Unwrap() error { return e.error }

func temporaryCatalog(err error) bool {
	return errors.Is(err, subs.ErrRateLimit) || errors.Is(err, subs.ErrNetwork) ||
		errors.Is(err, subs.ErrDNS) || errors.Is(err, subs.ErrTimeout)
}

func catalogDelay(n int, after time.Duration) time.Duration {
	return max(after, min(15*time.Minute, 30*time.Second<<min(5, max(0, n-1))))
}

func (w *bootWait) validCatalog(s *subs.Subscription, now time.Time) bool {
	if w.CatalogFailures == 0 {
		return w.CatalogRetryAt == 0
	}
	// subs.RetryAfter caps the provider interval at one day. Allow
	// one extra second for rounding the saved deadline upwards.
	return s != nil && s.Kind == "url" && w.CatalogFailures > 0 && w.CatalogFailures < maxCatalogChecks &&
		w.CatalogRetryAt > 0 && w.CatalogRetryAt <= now.Add(24*time.Hour+time.Second).Unix()
}

func (a *app) consumeWait(v *homeVPN) error {
	if !v.waitSaved {
		return nil
	}
	if a.disarmBoot() != nil {
		return errDisk
	}
	v.waitSaved = false
	return nil
}

// Atomically replace the previous wait with a limited reservation before
// a provider request. A reboot in that request consumes a catalog attempt,
// never a VLESS attempt. Never grant a retry beyond the last allowed one.
func (a *app) reserveCatalog(v *homeVPN, s *subs.Subscription) error {
	if v.network == nil || !v.network.AutoStart || !v.reconnect || !v.network.Reconnect ||
		s.Kind != "url" || v.catalogFailures+1 >= maxCatalogChecks {
		return a.consumeWait(v)
	}
	n := v.catalogFailures + 1
	return a.writeWait(v, n, time.Now().Add(catalogDelay(n, 0)).Unix()+1)
}

// Use the existing cron owner only. Restore its normal cadence before
// doing any preflight that could potentially open packet gates.
func (a *app) enterCatalogStandby(v *homeVPN) {
	if v.catalogStandby || v.link != nil || a.conn.core != nil || time.Until(v.retryAt) < 59*time.Second {
		return
	}
	if j, ok := v.jobs.(wanSchedule); ok {
		v.catalogStandby = j.SetWANStandby(true) == nil
	}
}

func (a *app) leaveCatalogStandby(v *homeVPN) bool {
	if !v.catalogStandby {
		return true
	}
	if j, ok := v.jobs.(wanSchedule); !ok || j.SetWANStandby(false) != nil {
		a.stop("Не удалось вернуть проверку защиты каждые 15 секунд. VPN выключен.")
		return false
	}
	v.catalogStandby = false
	return true
}

func (a *app) waitForCatalog(v *homeVPN, err *catalogUnavailable) {
	v.catalogFailures++
	if v.catalogFailures >= maxCatalogChecks {
		a.stop(catalogStop)
		return
	}
	v.retryAt = time.Now().Add(catalogDelay(v.catalogFailures, subs.RetryAfter(err)))
	if v.network.AutoStart {
		// Record a later deadline (notably Retry-After) before publishing
		// the next attempt. No writes on any of the intervening cron ticks.
		if e := a.writeWait(v, v.catalogFailures, v.retryAt.Unix()+1); e != nil {
			a.noteFailure(e)
			a.stop("Восстановление отменено. " + recoveryHint(e))
			return
		}
	}
	a.enterCatalogStandby(v)
	a.conn.message = catalogWaiting
	if v.catalogFailures == 1 {
		a.record(catalogWaiting)
	}
}
