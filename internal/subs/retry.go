package subs

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Keep the delay in memory only. Neither provider headers nor a changing
// countdown belong in the persisted subscription notice.
type retryError struct {
	cause error
	after time.Duration
}

func (e *retryError) Error() string { return e.cause.Error() }
func (e *retryError) Unwrap() error { return e.cause }

const maxRetryAfter = 24 * time.Hour

func retryResponse(resp *http.Response, now time.Time) error {
	cause := ErrNetwork
	if resp.StatusCode == http.StatusTooManyRequests {
		cause = ErrRateLimit
	}
	raw := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if raw == "" {
		return cause
	}
	var delay time.Duration
	if seconds, err := strconv.ParseUint(raw, 10, 64); err == nil {
		delay = time.Duration(min(seconds, uint64(maxRetryAfter/time.Second))) * time.Second
	} else if until, err := http.ParseTime(raw); err == nil {
		// Prefer a server-relative interval while the router clock is syncing.
		if sent, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			now = sent
		}
		delay = min(until.Sub(now), maxRetryAfter)
	}
	if delay <= 0 {
		return cause
	}
	return &retryError{cause: cause, after: delay}
}

func RetryAfter(err error) time.Duration {
	var retry *retryError
	if errors.As(err, &retry) {
		return retry.after
	}
	return 0
}

// Strip transport wrappers before returning an error to the panel. Keep
// only known local explanations, including the specific HWID refusal.
func FetchError(err error) error {
	if err == nil {
		return nil
	}
	var denied refusal
	if errors.As(err, &denied) {
		return denied
	}
	var retry *retryError
	if errors.As(err, &retry) {
		return retry
	}
	for _, cause := range []error{ErrDenied, ErrExpired, ErrDNS, ErrNetwork, ErrHTML,
		ErrTLS, ErrTimeout, ErrRedirect, ErrAddress, ErrLimit, ErrFormat, ErrNotFound,
		ErrRateLimit, ErrXrayFormat} {
		if errors.Is(err, cause) {
			return cause
		}
	}
	return ErrNetwork
}
