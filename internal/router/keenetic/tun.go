package keenetic

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"beam2pk/internal/probe"
)

var ErrPeer = errors.New("Устройство не найдено в домашней сети. Проверьте Wi-Fi и откройте панель с этого устройства.")
var ErrHooks = errors.New("Не подтверждены временные правила VPN на роутере.")

// Only this precise failure can be a lost lookup after a firewall reload.
// Keep ErrConflict semantics for everything outside managed TUN renewal.
var errTUNLookup = fmt.Errorf("%w Не подтверждён маршрут домашней сети через TUN.", ErrConflict)

func TUNLookupFailed(err error) bool {
	return err == errTUNLookup || err == ErrRouteRead
}

var (
	errIngress  = fmt.Errorf("%w Проверьте входящий трафик (PREROUTING).", ErrHooks)
	errFilter   = fmt.Errorf("%w Проверьте пересылку (FORWARD).", ErrHooks)
	errNAT      = fmt.Errorf("%w Проверьте исходящий трафик (POSTROUTING).", ErrHooks)
	errWGPath   = fmt.Errorf("%w Не подтверждён путь WireGuard через TUN.", ErrHooks)
	errCounters = fmt.Errorf("%w Нет счётчиков TCP и UDP.", ErrHooks)
	errReset    = fmt.Errorf("%w Сброшены счётчики правил TUN.", ErrHooks)
)

// HookReason preserves the failing chain without logging command output.
func HookReason(err error) string {
	if TUNLookupFailed(err) {
		return ErrRouteRead.Error()
	}
	for _, cause := range []error{errIngress, errFilter, errNAT, errWGPath, errCounters, errReset} {
		if errors.Is(err, cause) {
			return cause.Error()
		}
	}
	return ErrHooks.Error()
}

// HookDiagnostic accepts only a complete HookReason. A failed membership
// check alone does not establish that the firmware deleted the rule.
func HookDiagnostic(reason string) string {
	switch reason {
	case ErrRouteRead.Error():
		return "Не подтверждён маршрут домашней сети через таблицу 218."
	case errIngress.Error():
		return "Не подтверждено правило входящего трафика (PREROUTING)."
	case errFilter.Error():
		return "Не подтверждено правило пересылки трафика (FORWARD)."
	case errNAT.Error():
		return "Не подтверждено правило исходящего трафика (NAT, POSTROUTING)."
	case errWGPath.Error():
		return "Не подтверждён маршрут WireGuard через TUN."
	case errCounters.Error():
		return "Не удалось прочитать счётчики TCP и UDP."
	case errReset.Error():
		return "Сброшены счётчики правил TUN."
	case ErrHooks.Error():
		return "Временные правила изменились или не подтверждены."
	}
	return ""
}

func (t *Trial) TUNClient() netip.Addr {
	if t == nil || !t.validTUNScope() {
		return netip.Addr{}
	}
	return t.client
}

// Only complete Ethernet neighbours of the home bridge qualify. Never use a
// submitted MAC or a cached DHCP assignment as authority for the packet rule.
func neighbour(data string, ip netip.Addr) string {
	var result string
	target := ip.String()
	for line := range strings.Lines(data) {
		if !strings.HasPrefix(strings.TrimSpace(line), target) {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 6 || f[0] != target || f[5] != homeBridge {
			continue
		}
		flags, err := strconv.ParseUint(f[2], 0, 16)
		mac, me := net.ParseMAC(f[3])
		if result != "" || err != nil || flags&2 == 0 || f[1] != "0x1" || me != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			return ""
		}
		result = mac.String()
	}
	return result
}
func (t *Trial) currentMAC() string {
	arp, e := os.ReadFile("/proc/net/arp")
	if e != nil {
		return ""
	}
	return neighbour(string(arp), t.client)
}

// ForTUN binds a single device to its current L2 identity. This adapter
// cannot be promoted to bridge forwarding or retargeted.
func (t *Trial) ForTUN() (*Trial, error) {
	if t == nil || !t.client.IsValid() || t.localOnly || !t.profiles || t.tunMAC != "" || t.policy != nil {
		return nil, ErrConflict
	}
	home, e := HomeIPv4()
	if e != nil || !HomeClient(home, t.client) || home.Masked().String() != t.scope {
		return nil, ErrPeer
	}
	one := *t
	one.tunMAC = t.currentMAC()
	if !one.validTUNScope() {
		return nil, ErrPeer
	}
	return &one, nil
}
func (t *Trial) validTUNScope() bool {
	home, e := netip.ParsePrefix(t.scope)
	return e == nil && t.profiles && !t.localOnly && HomeClient(home, t.client) && validMAC(t.tunMAC)
}

func (t *Trial) tunReady() bool {
	return t.isTUN() && t.bound() && probe.TUNUp()
}

// Verify the actual policy lookup and firewall hooks with empty gates
// before admitting traffic. Repeat on each lease renewal.
func (t *Trial) tunPath() bool {
	if t.checkTUNPath() != nil {
		return false
	}
	_, _, ok := t.counts()
	return ok
}

// iproute2 may end the route at the interface name, or append attributes
// and a separate cache line. Never match a substring or a second route.
func tunLookup(raw string) bool {
	line, rest, _ := strings.Cut(strings.TrimSpace(raw), "\n")
	if rest = strings.TrimSpace(rest); rest != "" {
		if strings.ContainsRune(rest, '\n') || rest != "cache" &&
			!strings.HasPrefix(rest, "cache ") && !strings.HasPrefix(rest, "cache\t") {
			return false
		}
	}
	found, device := false, false
	for word := range strings.FieldsSeq(line) {
		if device {
			if word != probe.TUNName {
				return false
			}
			found, device = true, false
		} else if word == "dev" {
			if found {
				return false
			}
			device = true
		}
	}
	return found && !device
}

// Callers verify packet counters separately. On renewal healthyTUN
// already needs that same snapshot to check for unanswered traffic.
func (t *Trial) checkTUNPath() error {
	if !t.tunReady() {
		return ErrConflict
	}
	route, e := t.run("ip -4 route get 192.0.2.8 from " + t.sampleAddr().String() + " iif br0 mark " + mark)
	if e != nil || strings.TrimSpace(route) == "" {
		return ErrRouteRead
	}
	if !tunLookup(route) {
		return errTUNLookup
	}
	return t.verifyHooks()
}

// A firmware refresh can briefly make a read fail. Never reinstall rules
// or extend the lease on that basis. Require a complete successful pass.
func (t *Trial) verifyHooks() error {
	if err := t.checkHooks(); err == nil {
		return nil
	}
	time.Sleep(150 * time.Millisecond)
	return t.checkHooks()
}

func (t *Trial) checkHooks() error {
	if !t.isTUN() {
		return t.checkIngress()
	}
	// Reuse the install selectors without constructing a full plan of
	// bypasses, sets and add/delete pairs for every LAN device.
	var hookErr error
	check := func(_, undo string) {
		if hookErr != nil || undo == "ip -4 rule del"+wgPolicy {
			return // The shared policy route is checked by wgTUNPath.
		}
		if !strings.HasPrefix(undo, "iptables ") || !strings.Contains(undo, " -D ") {
			hookErr = ErrHooks
			return
		}
		if _, err := t.run(strings.Replace(undo, " -D ", " -C ", 1)); err != nil {
			switch {
			case strings.Contains(undo, " -D PREROUTING "):
				hookErr = errIngress
			case strings.Contains(undo, " -D POSTROUTING "):
				hookErr = errNAT
			default:
				hookErr = errFilter
			}
		}
	}
	t.planTUNOutputs(check)
	if hookErr != nil {
		return hookErr
	}
	if err := t.checkIngress(); err != nil {
		return err
	}
	if t.shareTUN() {
		t.addShareTUN(check)
		if hookErr != nil {
			return hookErr
		}
		if !wgTUNPath(t.run) {
			return errWGPath
		}
	}
	return nil
}

// One private policy table. Keep the existing Keenetic firewall decisions
// before our scoped FORWARD allowance. Prevent MASQUERADE to an unnumbered
// interface. The ingress rule is installed last and removed first.
func (t *Trial) planTUN(add func(string, string), rule func(string)) {
	for _, proto := range []string{"tcp", "udp"} {
		rule("-p " + proto + " -m set --match-set " + lease + " src -j MARK --set-mark " + mark)
	}
	if t.rejectQUIC {
		rule(quicTail)
	}
	route := " default dev " + probe.TUNName + " table " + table
	add("ip -4 route add"+route, "ip -4 route del"+route)
	policy := " pref " + table + " from " + t.source() + " iif br0 fwmark " + mark + " table " + table
	add("ip -4 rule add"+policy, "ip -4 rule del"+policy)
	t.planTUNOutputs(add)
	t.addIngress(add, true)
	if t.shareTUN() {
		t.addShareTUN(add)
	}
}

func (t *Trial) planTUNOutputs(add func(string, string)) {
	if t.rejectQUIC {
		t.planQUIC(add)
	}
	mac := ""
	if t.tunMAC != "" {
		mac = " -m mac --mac-source " + t.tunMAC
	}
	gates := " -m set --match-set " + gate + " src -m set --match-set " + lease + " src"
	dest := " -s " + t.source() + " -o " + probe.TUNName + " -m mark --mark " + mark
	const filter = "iptables -t filter "
	const nat = "iptables -t nat "
	forward := " -i br0" + dest + mac + gates + " -j ACCEPT"
	back := " -i " + probe.TUNName + " -o br0 -d " + t.source() + " -m conntrack --ctstate ESTABLISHED,RELATED -m set --match-set " + gate + " dst -m set --match-set " + lease + " dst -j ACCEPT"
	for _, f := range []string{forward, back} {
		add(filter+"-A FORWARD"+f, filter+"-D FORWARD"+f)
	}
	bypass := dest + gates + " -j ACCEPT"
	add(nat+"-I POSTROUTING 1"+bypass, nat+"-D POSTROUTING"+bypass)
}

// RX is written by the core back to Linux. TX is traffic handed to the tunnel.
// Counts contain no URLs or client payloads.
func (t *Trial) TUNPackets() (tx, rx uint64, ok bool) {
	if !t.isTUN() || !(t.validNetwork() || t.validTUNScope()) || !probe.TUNUp() {
		return
	}
	const stats = "/sys/class/net/" + probe.TUNName + "/statistics/"
	if tx, ok = packetCounter(stats + "tx_packets"); !ok {
		return
	}
	rx, ok = packetCounter(stats + "rx_packets")
	return
}

// A sysfs attribute may report a page-sized file for a decimal uint64.
// Read the entire small value without allocating a page per counter.
func packetCounter(path string) (uint64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	var b [32]byte
	n, err := io.ReadFull(f, b[:])
	f.Close()
	if err != io.ErrUnexpectedEOF {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b[:n])), 10, 64)
	return v, err == nil
}

type tunTraffic struct {
	tx, rx  uint64 // TUN device counters, independent of MARK counters.
	silent  bool   // New TCP traffic without any return packets.
	stalled bool   // New marked traffic without progress on the TUN device.
	// Last pair read during packet gate validation, also used by TProxy.
	tcp, udp uint64
	excluded uint64 // Marked LAN UDP/443 deliberately rejected before TUN.
	counted  bool
}

// Keep the original stop policy while distinguishing device counters,
// forward progress and absent replies in the panel's incident history.
type trafficIssue string

func (e trafficIssue) Error() string { return string(e) }
func (e trafficIssue) Unwrap() error { return ErrCheck }

const (
	deviceCounters trafficIssue = "Счётчики интерфейса TUN недоступны или сбросились."
	noDelivery     trafficIssue = "Пакеты помечены для TUN, но счётчик передачи не растёт."
	noReply        trafficIssue = "При отправке TCP через TUN не виден обратный трафик."
)

func TrafficReason(err error) string {
	var issue trafficIssue
	if errors.As(err, &issue) {
		return issue.Error()
	}
	return "Не удалось подтвердить прохождение трафика через TUN."
}

// A one-way UDP stream (or no traffic) does not imply a missing reply.
// Only consecutive samples with fresh TCP traffic can trigger this check.
func (s *tunTraffic) observe(tcp, rx uint64) bool {
	if tcp < s.tcp || rx < s.rx {
		return false
	}
	silent := tcp > s.tcp && rx == s.rx
	if silent && s.silent {
		return false
	}
	s.tcp, s.rx, s.silent = tcp, rx, silent
	return true
}

func (t *Trial) healthyTUN(s *tunTraffic) error {
	return t.sampleTUN(s, false, nil)
}

// A lower MARK count can be accepted only after read-only verification
// of the entire original ruleset and both still-live packet gates.
func (t *Trial) sampleTUN(s *tunTraffic, verifiedReset bool, regional *regionCounter) error {
	var excluded uint64
	tcp, udp, seen := t.packetCounts(regional, &excluded)
	if !seen {
		return errCounters
	}
	// A drop in either component needs the usual ruleset verification,
	// even when the net delivered count alone appears monotonic.
	if excluded < s.excluded && !verifiedReset {
		return errReset
	}
	tx, rx, ok := t.TUNPackets()
	if !ok {
		return deviceCounters
	}
	err := s.evaluate(tcp, udp, tx, rx, verifiedReset)
	if err == nil {
		s.excluded = excluded
		return nil
	}
	if err != noDelivery && err != noReply {
		return err
	}
	// MARK and TUN counters are separate snapshots. Give an in-flight
	// packet one chance to reach the device. Keep the same marked sample,
	// so this local reread never counts as another interval or HTTPS probe.
	time.Sleep(150 * time.Millisecond)
	afterTX, afterRX, ok := t.TUNPackets()
	if !ok || afterTX < tx || afterRX < rx {
		return deviceCounters
	}
	if err = s.evaluate(tcp, udp, afterTX, afterRX, verifiedReset); err == nil {
		s.excluded = excluded
	}
	return err
}

// Commit a complete observation only after all counters agree.
func (s *tunTraffic) evaluate(tcp, udp, tx, rx uint64, verifiedReset bool) error {
	if tx < s.tx || rx < s.rx {
		return deviceCounters
	}
	if (tcp != 0 || udp != 0) && tx == 0 {
		return noDelivery
	}
	next := *s
	if tcp < s.tcp || udp < s.udp {
		if !verifiedReset {
			return errReset
		}
		// Treat only the reset counter as new. Do not lose evidence of
		// unanswered traffic on the other protocol or a stalled device.
		if tcp < s.tcp {
			next.tcp = 0
		}
		if udp < s.udp {
			next.udp = 0
		}
	}
	// UDP still has to reach the TUN interface. This is separate from
	// expecting the remote application to send a reply.
	stalled := (tcp > next.tcp || udp > next.udp) && tx == next.tx
	if stalled && next.stalled {
		return noDelivery
	}
	if !next.observe(tcp, rx) {
		return noReply
	}
	next.tx, next.udp, next.stalled, next.counted = tx, udp, stalled, true
	if verifiedReset {
		next.keepWarnings(*s)
	}
	*s = next
	return nil
}

func (s *tunTraffic) keepWarnings(prev tunTraffic) {
	if prev.silent && prev.rx == s.rx {
		s.silent = true
	}
	if prev.stalled && prev.tx == s.tx {
		s.stalled = true
	}
}
