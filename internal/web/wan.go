package web

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// A successful path is never cached. Only the order of the next probes
// and a small set of TLS tickets survive an individual watchdog call.
var wanSites = [...]struct{ name, url string }{
	{"Google", "https://www.gstatic.com/generate_204"},
	{"Cloudflare", "https://cp.cloudflare.com/generate_204"},
	{"Яндекс", "https://ya.ru/robots.txt"},
}

const wanAttemptLimit = 2200 * time.Millisecond

// WAN loss is not a failed VLESS launch. Saturate after two short waits,
// then use the existing minute boundary for as long as this run is armed.
const slowWAN = 3

type wanWait struct {
	since  time.Time
	misses uint8
}

// Other adapters may keep their normal cadence. retryAt still bounds
// all actual WAN requests even if the temporary flag cannot be created.
type wanSchedule interface {
	SetWANStandby(bool) error
}

func (a *app) waitForWAN(v *homeVPN) {
	if a.vpn != v || v.stopped || v.link != nil || a.conn.core != nil {
		return
	}
	now := time.Now()
	w := &v.wanWait
	if w.since.IsZero() {
		if err := a.saveWANWait(v); err != nil {
			a.stop(err.Error())
			return
		}
		w.since = now
		a.rememberFault("WAN", errDirectCheck.Error())
		a.record("Ожидание интернета. Запуск VPN отложен.")
		a.conn.message = "Ждём интернет. После восстановления связи панель попробует подключиться к тому же серверу."
	}
	if w.misses < slowWAN {
		w.misses++
		if jobs, ok := v.jobs.(wanSchedule); w.misses == slowWAN && ok && jobs.SetWANStandby(true) != nil {
			a.record("Не удалось сократить число запусков cron. Проверки интернета остаются редкими.")
		}
	}
	if w.misses < slowWAN {
		v.retryAt = now.Add(time.Duration(w.misses) * 15 * time.Second)
		return
	}
	// Align with cron while preserving the monotonic deadline. When a
	// probe ends just before a boundary, avoid another probe immediately.
	delay := time.Minute - now.Sub(now.Truncate(time.Minute))
	if delay < 10*time.Second {
		delay += time.Minute
	}
	v.retryAt = now.Add(delay)
	a.conn.message = "Ждём интернет. Проверяем связь раз в минуту. Выбранный сервер сохранён."
}

// Restore the short cadence before any attempt to launch a core. Never
// risk admitting LAN traffic with a minute between watchdog callbacks.
func (a *app) leaveWANWait(v *homeVPN) bool {
	// The saved wait still covers device validation and the catalog
	// request. Consume it before the core starts, never on a WAN reply.
	if v.wanWait.since.IsZero() {
		return true
	}
	if v.wanWait.misses == slowWAN {
		if jobs, ok := v.jobs.(wanSchedule); ok && jobs.SetWANStandby(false) != nil {
			a.stop("Не удалось вернуть проверку защиты каждые 15 секунд. VPN выключен.")
			return false
		}
	}
	v.wanWait = wanWait{}
	a.record("Прямое соединение восстановлено. Подготовка к повторному запуску VPN.")
	return true
}

type wanSample struct {
	At          int64  `json:"at"`
	Site        string `json:"site,omitempty"`
	Attempts    int    `json:"attempts"`
	Fallbacks   int    `json:"fallbacks"`
	Failures    int    `json:"failures"`
	LastProblem string `json:"lastProblem,omitempty"`
	preferred   int
}

type wanVerifier struct {
	tr      http.RoundTripper
	timeout time.Duration
	last    atomic.Pointer[wanSample]
}

func (v *homeVPN) initWAN() {
	v.wan = &wanVerifier{
		tr: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384,
			ReadBufferSize: 1024, WriteBufferSize: 512,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(len(wanSites))},
		},
		timeout: wanAttemptLimit,
	}
	v.direct = v.wan.check
}

// Check the direct path separately from the VLESS probe. On a working
// network this costs a single request. Even three timeouts fit under 8s.
func (w *wanVerifier) check(ctx context.Context) bool {
	s := wanSample{}
	if prev := w.last.Load(); prev != nil {
		s.preferred = prev.preferred
		s.Fallbacks, s.Failures = prev.Fallbacks, prev.Failures
	}
	for attempt := 0; attempt < len(wanSites); attempt++ {
		if ctx.Err() != nil {
			return false
		}
		i := (s.preferred + attempt) % len(wanSites)
		// Give the last working WAN site a little more time on a loaded
		// router. Keep both fallback slots and headroom inside the budget.
		limit := w.timeout
		if deadline, ok := ctx.Deadline(); ok && attempt == 0 && limit == wanAttemptLimit {
			spare := time.Until(deadline) - time.Duration(len(wanSites))*limit - 400*time.Millisecond
			limit += max(0, min(spare, 800*time.Millisecond))
		}
		problem := w.request(ctx, i, limit)
		if ctx.Err() != nil {
			return false
		}
		s.Attempts++
		if problem != "" {
			s.LastProblem = wanSites[i].name + " · " + problem
			continue
		}
		s.Site, s.preferred = wanSites[i].name, i
		if attempt > 0 {
			s.Fallbacks++
		}
		break
	}
	if s.Site == "" {
		s.Failures++
	}
	s.At = time.Now().Unix()
	w.last.Store(&s)
	return s.Site != ""
}

// A 35-second trial has the original short deadline and two 204 targets.
func (w *wanVerifier) checkTrial(ctx context.Context) bool {
	for i := range 2 {
		if ctx.Err() != nil {
			return false
		}
		if w.request(ctx, i, w.timeout) == "" && ctx.Err() == nil {
			return true
		}
	}
	return false
}

func (w *wanVerifier) request(parent context.Context, i int, limit time.Duration) string {
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, wanSites[i].url, nil)
	if e != nil {
		return "адрес"
	}
	// RoundTrip never follows redirects. No proxy, cookies, or provider headers.
	res, e := w.tr.RoundTrip(req)
	if e != nil {
		var dns *net.DNSError
		var cert *tls.CertificateVerificationError
		switch {
		case errors.Is(e, context.DeadlineExceeded):
			return "тайм-аут"
		case errors.As(e, &dns):
			return "DNS"
		case errors.As(e, &cert):
			return "сертификат"
		default:
			return "соединение"
		}
	}
	defer res.Body.Close()
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
		return "TLS"
	}
	if ctx.Err() != nil {
		return "тайм-аут"
	}
	if req.URL.Hostname() != "ya.ru" {
		if res.StatusCode == http.StatusNoContent {
			return ""
		}
		return "нет HTTP 204"
	}
	// The independent domestic endpoint must return a known text marker.
	// Neither a captive portal, arbitrary HTTP 200 nor a redirect is enough.
	mime, _, _ := strings.Cut(res.Header.Get("Content-Type"), ";")
	if res.StatusCode != http.StatusOK || !strings.EqualFold(strings.TrimSpace(mime), "text/plain") {
		return "неожиданный ответ"
	}
	var buf [256]byte
	n, err := io.ReadFull(res.Body, buf[:])
	if ctx.Err() != nil {
		return "тайм-аут"
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "неполный ответ"
	}
	prefix := strings.ReplaceAll(string(buf[:n]), "\r\n", "\n")
	if !strings.HasPrefix(prefix, "# ya.ru\n") || !strings.Contains(prefix, "\nUser-agent: *\n") {
		return "неожиданный ответ"
	}
	return ""
}
