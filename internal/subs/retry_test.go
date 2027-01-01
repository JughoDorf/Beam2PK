package subs

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestProviderRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 29, 1, 2, 3, 0, time.UTC)
	date := now.Format(http.TimeFormat)
	later := now.Add(17 * time.Minute).Format(http.TimeFormat)
	for _, tc := range []struct {
		header, sent string
		want         time.Duration
	}{
		{"120", "", 2 * time.Minute},
		{" 9 ", "", 9 * time.Second},
		{later, "", 17 * time.Minute},
		{later, now.Add(-time.Hour).Format(http.TimeFormat), 77 * time.Minute},
		{date, later, 0},
		{"18446744073709551615", "", 24 * time.Hour},
		{"", "", 0}, {"-9", "", 0}, {"0", "", 0}, {"1.5", "", 0}, {"invalid", "", 0},
	} {
		for code, want := range map[int]error{429: ErrRateLimit, 503: ErrNetwork} {
			r := &http.Response{StatusCode: code, Header: http.Header{}}
			r.Header.Set("Retry-After", tc.header)
			r.Header.Set("Date", tc.sent)
			got := FetchError(fmt.Errorf("private URL: %w", retryResponse(r, now)))
			if !errors.Is(got, want) || got.Error() != want.Error() || RetryAfter(got) != tc.want {
				t.Fatal(code, tc.header, got, RetryAfter(got))
			}
		}
	}
}

func TestProviderRefusalTakesPrecedence(t *testing.T) {
	r := &http.Response{Header: http.Header{}, StatusCode: 429}
	r.Header.Set("Retry-After", "1800")
	_, err := readResponse(r, Source{}, "unit.invalid")
	if !errors.Is(err, ErrRateLimit) || RetryAfter(err) != 30*time.Minute {
		t.Fatal("provider deadline lost")
	}
	r.Header.Set("X-Hwid-Max-Devices-Reached", "true")
	_, err = readResponse(r, Source{}, "unit.invalid")
	if !errors.Is(err, ErrDenied) || FetchError(err) != deviceLimit || RetryAfter(err) != 0 {
		t.Fatal("denial scheduled as temporary outage")
	}
	if FetchError(errors.New("private provider text")) != ErrNetwork {
		t.Fatal("external text exposed")
	}
}
