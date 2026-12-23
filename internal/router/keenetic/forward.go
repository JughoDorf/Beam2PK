package keenetic

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Both kernel gates expire without userspace intervention. No expiry can
// reactivate a stale tunnel. A fresh, verified session is required.
const LeaseTime = 32 * time.Second

var ErrExpired = errors.New("Защитный таймер истёк. Восстановлен прямой маршрут.")
var ErrLeaseWrite = errors.New("Не удалось обновить таймер перехвата ipset.")

type Forward struct {
	t        *Trial
	until    time.Time
	closed   bool
	closeErr error
	traffic  tunTraffic
}

// ForwardTUN is separate from Forward so a missing client cannot silently
// change the scope to the bridge. Only the watchdog renews the short leases.
func (t *Trial) ForwardTUN(ctx context.Context) (*Forward, error) {
	if t == nil || !t.validTUNScope() || t.Available() != nil || !t.tunReady() {
		return nil, ErrConflict
	}
	return t.forward(ctx)
}

func (t *Trial) Forward(ctx context.Context) (*Forward, error) {
	if t.localOnly || t.policy != nil || t.client.IsValid() || t.Available() != nil {
		return nil, ErrConflict
	}
	return t.forward(ctx)
}
func (t *Trial) forward(ctx context.Context) (*Forward, error) {
	var keep bool
	f := &Forward{t: t}
	err := t.install(ctx, false, func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := f.extend(true); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		keep = true
		return nil
	}, &keep)
	if err != nil {
		return nil, err
	}
	return f, nil
}
func (f *Forward) Valid() bool                      { return !f.closed && time.Now().Before(f.until) }
func (f *Forward) Counters() (uint64, uint64, bool) { return f.t.counts() }
func (f *Forward) Renew() error {
	if !f.Valid() {
		return ErrExpired
	}
	if f.t.Available() != nil {
		return ErrConflict
	}
	return f.extend(false)
}
func (f *Forward) extend(initial bool) error {
	t := f.t
	if t.isTUN() {
		if err := t.checkTUNPath(); err != nil {
			return err
		}
		if err := t.healthyTUN(&f.traffic); err != nil {
			return err
		}
		return f.renewSets(initial, t.sampleAddr())
	}
	if t.policy != nil && !t.bound() {
		return ErrConflict
	}
	if t.policy != nil && !t.verifyHooks() {
		return ErrHooks
	}
	if t.policy == nil && t.client.IsValid() {
		return ErrConflict
	}
	scope, err := netip.ParsePrefix(t.scope)
	if err != nil || !scope.Addr().Is4() || !scope.Addr().IsPrivate() {
		return ErrConflict
	}
	if _, _, ok := t.counts(); !ok {
		return ErrConflict
	}
	rules, err := t.run("iptables -t mangle -S")
	if err != nil || !strings.Contains(rules, "-j "+chain) {
		return ErrConflict
	}
	routes, err := t.run("ip -4 route show table " + table)
	if err != nil || !strings.Contains(routes, "local default dev lo") {
		return ErrConflict
	}
	policies, err := t.run("ip -4 rule show")
	if err != nil || !strings.Contains(policies, "fwmark "+mark) || !strings.Contains(policies, "lookup "+table) {
		return ErrConflict
	}
	if t.policy != nil {
		return f.renewSets(initial, t.sampleAddr())
	}
	return f.renewSets(initial, scope.Addr().Next())
}

func (f *Forward) renewSets(initial bool, member netip.Addr) error {
	t := f.t
	if t.policy != nil {
		if !t.validNetwork() || t.sampleAddr() != member {
			return ErrConflict
		}
	} else if t.client.IsValid() && (!t.validTUNScope() || t.client != member) || t.tunMAC != "" && !t.client.IsValid() {
		return ErrConflict
	}
	until := time.Now().Add(LeaseTime)
	if !initial {
		for _, set := range []string{lease, gate} {
			if _, err := t.run("ipset test " + set + " " + member.String()); err != nil {
				return ErrExpired
			}
			if t.shareTUN() {
				if _, err := t.run("ipset test " + set + " " + sharePeer); err != nil {
					return ErrExpired
				}
			}
		}
	}
	for _, name := range []string{lease, gate} {
		if !initial && !f.Valid() {
			return ErrExpired
		}
		if _, err := t.run("ipset -exist add " + name + " " + t.source() + " timeout " + strconv.Itoa(int(LeaseTime/time.Second))); err != nil {
			return ErrLeaseWrite
		}
		if t.shareTUN() {
			if !initial && !f.Valid() {
				return ErrExpired
			}
			if _, err := t.run("ipset -exist add " + name + " " + shareCIDR + " timeout " + strconv.Itoa(int(LeaseTime/time.Second))); err != nil {
				return ErrLeaseWrite
			}
		}
	}
	f.until = until
	return nil
}

// Remove the packet gates before dismantling our exact rules, never flush a
// system chain. A missing command cannot disable the ipset expiry in Linux.
func (f *Forward) Close() error {
	if f.closed {
		return f.closeErr
	}
	f.closed = true
	for _, name := range []string{gate, lease} {
		f.t.run("ipset flush " + name)
	}
	ops := f.t.plan()
	for i := len(ops) - 1; i >= 0; i-- {
		f.t.undo(ops[i].undo)
	}
	// Inspect the final state even when all commands succeeded. Keenetic
	// can reload rules concurrently, or remove the TUN route before us.
	if f.t.checkRules(true) != nil {
		f.closeErr = ErrCleanup
	}
	return f.closeErr
}
