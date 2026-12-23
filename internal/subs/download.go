package subs

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var ErrNetwork = errors.New("Не удалось получить подписку. Проверьте адрес и доступность провайдера.")
var ErrDNS = errors.New("Не удалось определить IP сервера подписки. Проверьте адрес и DNS.")
var ErrTLS = errors.New("Сертификат HTTPS не прошёл проверку. Проверьте адрес и системную дату.")
var ErrTimeout = errors.New("Сервер подписки не ответил вовремя. Повторите попытку позже.")
var ErrHTML = errors.New("Получена веб-страница. Используйте прямую ссылку на подписку из кабинета провайдера.")
var ErrRedirect = errors.New("Подписка перенаправляет на другой адрес. Используйте прямую HTTPS-ссылку провайдера.")
var ErrAddress = errors.New("Нужна публичная HTTPS-ссылка без логина и пароля в адресе.")
var excluded = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"),
}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, prefix := range excluded {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
func dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		return nil, ErrAddress
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if e != nil {
		return nil, ErrDNS
	}
	for _, ip := range ips {
		if !public(ip) {
			return nil, ErrAddress
		}
	}
	d := net.Dialer{Timeout: 4 * time.Second}
	for _, ip := range ips {
		conn, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if e == nil {
			return conn, nil
		}
	}
	return nil, ErrNetwork
}

// Only request the provider's JSON representation when explicitly selected.
// Retain the original URL (including escaping and query) for ordinary refreshes.
func subscriptionURL(src Source) (*url.URL, error) {
	u, err := url.Parse(src.URL)
	if err != nil || len(src.URL) > 4096 || u.Scheme != "https" || !validHost(u.Hostname()) || u.User != nil || u.Fragment != "" {
		return nil, ErrAddress
	}
	if src.XrayJSON {
		path := strings.TrimRight(u.EscapedPath(), "/")
		if path == "" {
			return nil, ErrAddress
		}
		if !strings.HasSuffix(path, "/json") {
			path += "/json"
		}
		u.Path, err = url.PathUnescape(path)
		if err != nil {
			return nil, ErrAddress
		}
		u.RawPath = path
	}
	return u, nil
}
func Fetch(ctx context.Context, src Source) (Subscription, error) {
	var zero Subscription
	u, err := subscriptionURL(src)
	if err != nil {
		return zero, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return zero, ErrAddress
	}
	for k, v := range map[string]string{"User-Agent": src.Agent, "X-Hwid": src.HWID, "X-Device-Os": src.OS} {
		if v != "" {
			if len(v) > 256 || strings.ContainsAny(v, "\r\n") {
				return zero, ErrAddress
			}
			req.Header.Set(k, v)
		}
	}
	if src.Agent == "" {
		req.Header.Set("User-Agent", "Beam2PK/0.4")
	}
	client := http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768},
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 3 || next.URL.Scheme != "https" || next.URL.User != nil || !strings.EqualFold(next.URL.Host, u.Host) {
				return ErrRedirect
			}
			return nil
		}}
	resp, err := client.Do(req)
	if err != nil {
		var cert *tls.CertificateVerificationError
		if errors.As(err, &cert) {
			return zero, ErrTLS
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return zero, ErrTimeout
		}
		for _, cause := range []error{ErrAddress, ErrDNS, ErrRedirect} {
			if errors.Is(err, cause) {
				return zero, cause
			}
		}
		return zero, ErrNetwork
	}
	defer resp.Body.Close()
	return readResponse(resp, src, u.Hostname())
}
func readResponse(resp *http.Response, src Source, host string) (Subscription, error) {
	var zero Subscription
	if err := refusalHeaders(resp); err != nil {
		return zero, err
	}
	switch resp.StatusCode {
	case 404, 410:
		return zero, errors.New("Провайдер не нашёл подписку. Проверьте, действует ли ссылка.")
	case 429:
		return zero, errors.New("Провайдер ограничил частоту запросов. Попробуйте позже.")
	}
	if resp.StatusCode != 200 {
		return zero, ErrNetwork
	}
	if resp.ContentLength > MaxBody {
		return zero, ErrLimit
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return zero, ErrHTML
	}
	meta := map[string]int64{}
	for _, item := range strings.Split(resp.Header.Get("Subscription-Userinfo"), ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(item), "=")
		n, e := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if e == nil && n > 0 && n < 1<<62 {
			meta[strings.ToLower(strings.TrimSpace(k))] = n
		}
	}
	if exp := meta["expire"]; exp > 0 && exp <= time.Now().Unix() {
		return zero, ErrExpired
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if e != nil {
		return zero, ErrNetwork
	}
	s, e := Parse(data)
	if e != nil {
		return zero, e
	}
	if src.XrayJSON && s.Format != "Xray JSON" {
		return zero, errors.New("Провайдер не вернул Xray JSON. Проверьте поддержку формата /json.")
	}
	s.Kind = "url"
	s.Source = src
	s.Title = resp.Header.Get("Profile-Title")
	if strings.HasPrefix(strings.ToLower(s.Title), "base64:") {
		decoded, _ := decode(s.Title[7:])
		s.Title = string(decoded)
	}
	s.Title = Label(s.Title)
	if s.Title == "" {
		s.Title = host
	}
	if err := refusalText(s.Title); err != nil {
		return zero, err
	}
	s.Used = meta["upload"] + meta["download"]
	s.Total = meta["total"]
	s.Expires = meta["expire"]
	if v, e := strconv.Atoi(resp.Header.Get("Profile-Update-Interval")); e == nil && v > 0 && v <= 8760 {
		s.Interval = int64(v)
	}
	return s, nil
}
