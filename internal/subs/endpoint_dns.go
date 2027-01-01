package subs

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

// EndpointDNS belongs to one manually selected gateway session, under
// the panel's connection lock. Never share it with parallel probes, save
// it on disk or treat it as a source of addresses. Each launch requires
// a fresh, entirely public answer for the verified subscription node.
type EndpointDNS struct {
	host               string
	port               int
	current, confirmed netip.Addr
	// Most recent failure first. At most five core launch attempts.
	recent [5]netip.Addr
}

// Failed is only for a failed exit check. A provider outage, a rule repair
// or a resource problem is not evidence against the current address.
func (d *EndpointDNS) Failed() {
	if !d.current.IsValid() || d.recent[0] == d.current {
		return
	}
	i := len(d.recent) - 1
	for j, ip := range d.recent {
		if !ip.IsValid() || ip == d.current {
			i = j
			break
		}
	}
	copy(d.recent[1:i+1], d.recent[:i])
	d.recent[0] = d.current
}

// Confirmed is called only after the actual core, route and capture
// checks. It reports a change relative to the last successful launch.
func (d *EndpointDNS) Confirmed() bool {
	if !d.current.IsValid() {
		return false
	}
	changed := d.confirmed.IsValid() && d.current != d.confirmed
	d.confirmed = d.current
	return changed
}

func (d *EndpointDNS) Stable() {
	d.recent = [5]netip.Addr{}
}

func (d *EndpointDNS) Pin(ctx context.Context, n Node) (Node, error) {
	return d.pin(ctx, n, net.DefaultResolver.LookupNetIP)
}

// Check compares an immutable copy with the router's current resolver on
// explicit request. Neither names nor addresses leave this package. This
// must never trigger reselection or close an active connection.
func (d EndpointDNS) Check(ctx context.Context) string {
	return d.check(ctx, net.DefaultResolver.LookupNetIP)
}

func (d EndpointDNS) check(ctx context.Context, lookup func(context.Context, string, string) ([]netip.Addr, error)) string {
	if !d.confirmed.IsValid() || d.confirmed != d.current || d.host == "" || ctx.Err() != nil {
		return ""
	}
	if _, err := netip.ParseAddr(d.host); err == nil {
		return "Сервер VPN задан IP-адресом. Сверка DNS не нужна."
	}
	ips, err := lookup(ctx, "ip", d.host)
	if err != nil || len(ips) == 0 || ctx.Err() != nil {
		return "Не удалось сверить адрес сервера VPN с DNS роутера. Соединение не менялось."
	}
	found := false
	for _, ip := range ips {
		if !public(ip) {
			return "DNS сервера VPN вернул недопустимый адрес. Проверьте DNS перед повторным запуском."
		}
		found = found || ip.Unmap() == d.confirmed
	}
	if found {
		return "Адрес подключённого сервера VPN есть в текущем ответе DNS."
	}
	return "В текущем ответе DNS нет адреса подключённого сервера VPN. Это не доказывает обрыв. При следующем подключении адрес будет проверен заново."
}

func (d *EndpointDNS) pin(ctx context.Context, n Node, lookup func(context.Context, string, string) ([]netip.Addr, error)) (Node, error) {
	if !n.normalize() {
		return Node{}, ErrFormat
	}
	if ctx.Err() != nil {
		return Node{}, ctx.Err()
	}
	if d != nil && d.host != "" && (!strings.EqualFold(d.host, n.Host) || d.port != n.Port) {
		// A different endpoint is a new selection, not DNS rotation.
		return Node{}, ErrAddress
	}
	ips, err := lookup(ctx, "ip", n.Host)
	if ctx.Err() != nil {
		return Node{}, ctx.Err()
	}
	if err != nil || len(ips) == 0 {
		return Node{}, ErrNetwork
	}
	var selected netip.Addr
	best := -1
	for _, addr := range ips {
		ip := addr.Unmap()
		if !public(addr) {
			return Node{}, ErrAddress
		}
		// Retain the original IPv4 preference. Within a family, prefer
		// a working pin despite DNS reordering, then new addresses, then
		// the least recently failed IP still present in the new answer.
		score := 0
		if d != nil {
			score = len(d.recent)
			if ip == d.current {
				score++
			}
			for j, failed := range d.recent {
				if failed == ip {
					score = j
					break
				}
			}
		}
		if !selected.IsValid() || ip.Is4() && !selected.Is4() || ip.Is4() == selected.Is4() && score > best {
			selected, best = ip, score
		}
	}
	if d != nil {
		if d.host == "" {
			d.host, d.port = strings.Clone(n.Host), n.Port
		}
		d.current = selected
	}
	return pinTransport(n, selected.String()), nil
}
