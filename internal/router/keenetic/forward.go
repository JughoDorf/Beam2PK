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

var ErrExpired = errors.New("Срок защиты истёк. Перехват трафика больше не подтверждён.")
var ErrGateMismatch = errors.New("Состав или срок действия правил ipset для домашней сети и WireGuard не совпадает с текущим подключением.")
var ErrGateRead = errors.New("Не удалось завершить чтение защитного набора ipset.")
var ErrRouteRead = errors.New("Не удалось подтвердить маршрут или правило таблицы 218.")
var ErrLeaseWrite = errors.New("Не удалось обновить таймер перехвата ipset.")

type Forward struct {
	t        *Trial
	admit    func() error // only set during a serialized open or renewal
	until    time.Time
	closed   bool
	closeErr error
	traffic  tunTraffic
	region   regionCounter
	epoch    uint32
	useTests bool // use ipset test when shared listings are unavailable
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
	return t.forwardChecked(ctx, nil)
}

func (t *Trial) forwardChecked(ctx context.Context, ready func() error) (*Forward, error) {
	var keep bool
	f := &Forward{t: t}
	f.admit = func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ready != nil {
			return ready()
		}
		return nil
	}
	err := t.install(ctx, false, func() error {
		if err := f.admit(); err != nil {
			return err
		}
		if err := f.extend(true); err != nil {
			return err
		}
		if err := f.admit(); err != nil {
			return err
		}
		keep = true
		return nil
	}, &keep)
	f.admit = nil
	if err != nil {
		return nil, err
	}
	return f, nil
}
func (f *Forward) Valid() bool                      { return !f.closed && time.Now().Before(f.until) }
func (f *Forward) ValidUntil() int64                { return f.until.Unix() }
func (f *Forward) CounterEpoch() uint32             { return f.epoch }
func (f *Forward) Counters() (uint64, uint64, bool) { return f.t.counts() }

// LastCounters is for the dashboard while it holds the session lock.
// Never use these values to renew a lease or validate a replacement gate.
func (f *Forward) LastCounters() (uint64, uint64, bool) {
	if !f.Valid() || !f.traffic.counted {
		return 0, 0, false
	}
	return f.traffic.tcp, f.traffic.udp, true
}

// RegionIPv4 reports only the last successful lease sample. A configured
// set is not proof of traffic, and a missing sample is not zero packets.
func (f *Forward) RegionIPv4() (configured bool, packets uint64, counted bool) {
	if f == nil || !f.Valid() || f.t == nil || f.t.policy == nil || f.t.ruFile == "" {
		return false, 0, false
	}
	return true, f.region.packets, f.region.known
}

// An administrative read just before removing rules is not an idle interval.
// Preserve a pending warning until the device progresses or the next check.
func (f *Forward) BeforeRepair() error {
	if !f.Valid() {
		return ErrExpired
	}
	// A firmware notification can arrive immediately after the scheduled
	// sample. Check device continuity, but never let that extra read
	// create or confirm a second interval without a reply.
	next := f.traffic
	next.silent, next.stalled = false, false
	err := f.t.healthyTUN(&next)
	if errors.Is(err, errCounters) || errors.Is(err, errReset) {
		// A removed or replaced mangle chain has no comparable counters.
		return nil
	}
	if err == nil {
		next.silent, next.stalled = false, false
		next.keepWarnings(f.traffic)
		f.traffic = next
	}
	return err
}

func (f *Forward) ResumeTraffic(old *Forward) error {
	if old == nil || !old.closed || old.closeErr != nil || f.t == nil ||
		old.t.captureOwner() != f.t.captureOwner() || f.traffic.rx < old.traffic.rx {
		return ErrCheck
	}
	if old.traffic.counted && (!f.traffic.counted || f.traffic.tx < old.traffic.tx) {
		return ErrCheck
	}
	f.traffic.keepWarnings(old.traffic)
	return nil
}

// Read-only fast path for NDM notifications. Never extend a lease on an event.
func (f *Forward) CheckFirewall() error {
	err := f.readFirewall()
	// NDM may announce a table before it is completely populated.
	// Re-read only on a missing hook, leaving time for the scheduled check.
	for _, pause := range []time.Duration{150 * time.Millisecond, 450 * time.Millisecond} {
		if !errors.Is(err, ErrHooks) || !f.Valid() || time.Until(f.until) <= 6*time.Second+pause {
			break
		}
		time.Sleep(pause)
		err = f.readFirewall()
	}
	if !f.Valid() {
		return ErrExpired
	}
	return err
}

func (f *Forward) readFirewall() error {
	if !f.Valid() {
		return ErrExpired
	}
	if err := f.t.checkHooks(); err != nil {
		return err
	}
	if _, _, ok := f.t.counts(); !ok {
		return errCounters
	}
	return nil
}

// RenewChecked runs under the same application lock as Close and repair.
// The process and the cron job can exit independently during a slow -C.
// Do not retain references to the application between calls.
func (f *Forward) RenewChecked(ready func() error) error {
	if ready == nil || f.admit != nil {
		return ErrConflict
	}
	f.admit = ready
	defer func() { f.admit = nil }()
	return f.Renew()
}

func (f *Forward) Renew() error {
	if !f.Valid() {
		return ErrExpired
	}
	if err := f.t.Available(); err != nil {
		return err
	}
	err := f.extend(false)
	// A firmware refresh can briefly hide a hook or route. Retry an
	// inconclusive read only before any writes, with a larger reserve.
	// An explicit mismatch, missing ipset member or partial write must stop.
	retryHooks := errors.Is(err, ErrHooks) && time.Until(f.until) > 3*time.Second
	retryRead := (errors.Is(err, ErrRouteRead) || errors.Is(err, ErrGateRead)) && time.Until(f.until) > 6*time.Second
	if (retryHooks || retryRead) && f.t.policy != nil {
		if e := f.canRenew(); e != nil {
			return e
		}
		// A hook may be replaced inside this renewal. Even a larger packet
		// count need not share the baseline of the previous snapshot.
		f.epoch++
		time.Sleep(450 * time.Millisecond)
		if e := f.canRenew(); e != nil {
			return e
		}
		if err := f.t.Available(); err != nil {
			return err
		}
		if err == errReset {
			return f.renewAfterReset()
		}
		return f.extendAttempt(leaseRetry)
	}
	return err
}

// Only an intact home TUN can keep its current capture after a MARK reset.
// The strict check-only path validates the original selectors, both packet
// gates, overlay exceptions, routes and outputs. No repair or scope change.
func (f *Forward) renewAfterReset() error {
	if err := f.canRenew(); err != nil {
		return err
	}
	t := f.t
	ready := func() bool {
		return f.Valid() && time.Until(f.until) > 6*time.Second && t.tunReady()
	}
	if _, err := t.repairOutputs(true, ready); err != nil {
		return errReset
	}
	return f.renewTUN(leaseAfterReset)
}

type leaseAttempt uint8

const (
	leaseInitial leaseAttempt = iota
	leaseNormal
	leaseRetry
	leaseAfterReset
)

// Commit both observations only with a successful lease. Regional RETURN
// packets never enter the MARK vs device comparison, even after a reset.
func (f *Forward) renewTUN(attempt leaseAttempt) error {
	next := f.traffic
	var regional regionCounter
	sampleErr := f.t.sampleTUN(&next, attempt == leaseAfterReset, &regional)
	return f.commitTUNSample(attempt, next, regional, sampleErr)
}

func (f *Forward) commitTUNSample(attempt leaseAttempt, next tunTraffic, regional regionCounter, sampleErr error) error {
	if sampleErr != nil {
		// During a firmware reload the first read may see a missing hook
		// and only the retry can see the replacement MARK counters. Handle
		// that reset here, before any write, never after renewSets.
		if attempt == leaseRetry && sampleErr == errReset {
			return f.renewAfterReset()
		}
		return sampleErr
	}
	initial := attempt == leaseInitial
	if !initial && !f.Valid() {
		return ErrExpired
	}
	if err := f.renewSets(initial, f.t.sampleAddr()); err != nil {
		return err
	}
	f.traffic, f.region = next, regional
	return nil
}

func (f *Forward) extend(initial bool) error {
	if initial {
		return f.extendAttempt(leaseInitial)
	}
	return f.extendAttempt(leaseNormal)
}

func (f *Forward) extendAttempt(attempt leaseAttempt) error {
	t := f.t
	if t.isTUN() {
		if err := t.checkTUNPath(); err != nil {
			return err
		}
		return f.renewTUN(attempt)
	}
	if t.policy != nil && !t.bound() {
		return ErrConflict
	}
	if t.policy != nil {
		if err := t.verifyHooks(); err != nil {
			return err
		}
	}
	if t.policy == nil && t.client.IsValid() {
		return ErrConflict
	}
	scope, err := netip.ParsePrefix(t.scope)
	if err != nil || !scope.Addr().Is4() || !scope.Addr().IsPrivate() {
		return ErrConflict
	}
	var regional regionCounter
	tcp, udp, ok := t.readCounts(&regional)
	if !ok {
		if t.policy != nil {
			return errCounters
		}
		return ErrConflict
	}
	// Scoped sessions already verified every expected ingress rule.
	// Only the legacy bridge path needs the complete mangle listing.
	if t.policy == nil {
		const jump = "-j " + chain
		rules, err := t.run("iptables -t mangle -S")
		if err != nil || !strings.HasSuffix(rules, jump) && !strings.Contains(rules, jump+"\n") {
			return ErrConflict
		}
	}
	routes, err := t.run("ip -4 route show table " + table)
	if err != nil || strings.TrimSpace(routes) == "" {
		return ErrRouteRead
	}
	if !tproxyRoute(routes) {
		return ErrConflict
	}
	policies, err := t.run("ip -4 rule show")
	if err != nil {
		return ErrRouteRead
	}
	if !tproxyPolicy(policies, t.policy == nil) {
		if t.policy != nil && !hasPriority(policies) {
			return ErrRouteRead
		}
		return ErrConflict
	}
	member := scope.Addr().Next()
	if t.policy != nil {
		member = t.sampleAddr()
	}
	if err := f.renewSets(attempt == leaseInitial, member); err != nil {
		return err
	}
	// Publish one consistent snapshot, never a new packet count paired
	// with the regional counter of the previous successful lease.
	f.traffic.tcp, f.traffic.udp, f.traffic.counted = tcp, udp, true
	f.region = regional
	return nil
}

// Both modes use the same br0 selectors. A single missing MAC must
// prevent renewing both packet gates. Do not cache previous results.
func (t *Trial) checkIngress() error {
	if t.rejectQUIC && !t.isTUN() {
		ok := false
		t.planQUIC(func(_, undo string) {
			_, err := t.run(strings.Replace(undo, " -D ", " -C ", 1))
			ok = err == nil
		})
		if !ok {
			return errFilter
		}
	}
	if p := t.policy; p != nil && p.scope == "selected" && p.ingress != nil {
		raw, err := t.run(ingressList)
		if err == nil {
			valid, conflict := p.ingress.inspect(raw, len(p.sources))
			if conflict {
				return errIngress
			}
			if valid {
				return nil
			}
		}
	}
	return t.checkIngressIndividually()
}

func (t *Trial) checkIngressIndividually() error {
	checked := false
	for cmd := range t.ingressRules("iptables -t mangle -C PREROUTING") {
		if _, err := t.run(cmd); err != nil {
			return errIngress
		}
		checked = true
	}
	if !checked {
		return errIngress
	}
	return nil
}

// The isolated TProxy table contains only our local default. Match the
// interface token exactly, allowing iproute2's trailing route attributes.
func tproxyRoute(raw string) bool {
	line := strings.TrimSpace(raw)
	if strings.ContainsRune(line, '\n') {
		return false
	}
	var f [4]string
	return tproxyFields(line, f[:]) >= len(f) && f[0] == "local" &&
		(f[1] == "default" || f[1] == "0.0.0.0/0") && f[2] == "dev" && f[3] == "lo"
}

// Called only on a failed policy lookup. A different rule with this
// priority is a conflict, not a transient gap in the listing.
func hasPriority(raw string) bool {
	for line := range strings.Lines(raw) {
		if strings.HasPrefix(strings.TrimSpace(line), table+":") {
			return true
		}
	}
	return false
}

func fullMark(value string) bool {
	return value == mark || value == mark+"/0xffffffff"
}

// Keep only the fields we need. Signal one extra field so exact policy
// checks reject additional selectors even on unexpectedly long lines.
func tproxyFields(line string, dst []string) int {
	n := 0
	for field := range strings.FieldsSeq(line) {
		if n == len(dst) {
			return n + 1
		}
		dst[n] = field
		n++
	}
	return n
}

func tproxyPolicy(raw string, legacy bool) bool {
	if legacy && strings.TrimSpace(raw) == "fwmark "+mark+" lookup "+table {
		return true
	}
	// Never combine a mark from one rule with a lookup from another. The
	// selectors can be printed in either order. The priority is exclusive.
	found := false
	for line := range strings.Lines(raw) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, table+":") {
			continue
		}
		var f [9]string
		if found || tproxyFields(line, f[:]) != len(f) || f[0] != table+":" || f[1] != "from" ||
			(f[2] != "all" && f[2] != "0.0.0.0/0") || f[7] != "lookup" || f[8] != table {
			return false
		}
		found = f[3] == "fwmark" && fullMark(f[4]) && f[5] == "iif" && f[6] == "br0" ||
			f[3] == "iif" && f[4] == "br0" && f[5] == "fwmark" && fullMark(f[6])
		if !found {
			return false
		}
	}
	return found
}

func (f *Forward) canRenew() error {
	if !f.Valid() {
		return ErrExpired
	}
	if f.admit != nil {
		return f.admit()
	}
	return nil
}

func (f *Forward) checkMembers(member netip.Addr, shared bool) error {
	if shared && !f.useTests {
		for _, name := range []string{lease, gate} {
			if err := f.canRenew(); err != nil {
				return err
			}
			switch f.t.readGate(name, 1) {
			case gateLive:
				continue
			case gateInvalid:
				return ErrGateMismatch
			}
			// Unsupported output: start over, including the first set.
			f.useTests = true
			break
		}
		if !f.useTests {
			return nil
		}
	}
	addr := member.String()
	for _, name := range []string{lease, gate} {
		if err := f.canRenew(); err != nil {
			return err
		}
		if _, err := f.t.run("ipset test " + name + " " + addr); err != nil {
			if errors.Is(err, ErrGateRead) {
				return ErrGateRead
			}
			return ErrExpired
		}
		if shared {
			if err := f.canRenew(); err != nil {
				return err
			}
			if _, err := f.t.run("ipset test " + name + " " + sharePeer); err != nil {
				if errors.Is(err, ErrGateRead) {
					return ErrGateRead
				}
				return ErrExpired
			}
		}
	}
	return nil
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
	if f.closed || !initial && !f.Valid() {
		return ErrExpired
	}
	shared := t.shareTUN()
	if !initial {
		if err := f.checkMembers(member, shared); err != nil {
			return err
		}
	}
	timeout := " timeout " + strconv.Itoa(int(LeaseTime/time.Second))
	source := t.source()
	// Start the new deadline just before the first write. The membership
	// reads above are covered by the old lease, not by the new timeout.
	until := time.Now().Add(LeaseTime)
	allowWrite := func(name string) error {
		if !initial {
			return f.canRenew()
		}
		if name == gate && f.admit != nil {
			return f.admit()
		}
		return nil
	}
	for _, name := range []string{lease, gate} {
		if err := allowWrite(name); err != nil {
			return err
		}
		if _, err := t.run("ipset -exist add " + name + " " + source + timeout); err != nil {
			return ErrLeaseWrite
		}
		if shared {
			if err := allowWrite(name); err != nil {
				return err
			}
			if _, err := t.run("ipset -exist add " + name + " " + shareCIDR + timeout); err != nil {
				return ErrLeaseWrite
			}
		}
	}
	// The last command can finish after the old deadline. Never translate
	// that gap into an uninterrupted lease. The caller will close both gates.
	if !initial && f.admit != nil {
		if err := f.admit(); err != nil {
			return err
		}
	}
	now := time.Now()
	if f.closed || !now.Before(until) || !initial && !now.Before(f.until) {
		return ErrExpired
	}
	f.until = until
	return nil
}

func (t *Trial) closeGates() {
	for _, name := range []string{gate, lease} {
		t.run("ipset flush " + name)
	}
}

// Remove the packet gates before dismantling our exact rules, never flush a
// system chain. A missing command cannot disable the ipset expiry in Linux.
func (f *Forward) Close() error {
	if f.closed {
		return f.closeErr
	}
	f.closed = true
	f.t.closeGates()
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
