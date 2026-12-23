package keenetic

import (
	"errors"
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
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || f[0] != ip.String() || f[5] != homeBridge {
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
	m, me := net.ParseMAC(t.tunMAC)
	return e == nil && t.profiles && !t.localOnly && HomeClient(home, t.client) && me == nil && len(m) == 6 && m.String() == t.tunMAC && m[0]&1 == 0 && t.tunMAC != "00:00:00:00:00:00"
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

// Callers verify packet counters separately. On renewal healthyTUN
// already needs that same snapshot to check for unanswered traffic.
func (t *Trial) checkTUNPath() error {
	if !t.tunReady() {
		return ErrConflict
	}
	route, e := t.run("ip -4 route get 192.0.2.8 from " + t.sampleAddr().String() + " iif br0 mark " + mark)
	if e != nil || !strings.Contains(route, "dev "+probe.TUNName+" ") {
		return ErrConflict
	}
	if !t.verifyHooks() {
		return ErrHooks
	}
	return nil
}

// A firmware refresh can briefly make a read fail. Never reinstall rules
// or extend the lease on that basis. Require a complete successful pass.
func (t *Trial) verifyHooks() bool {
	check := func() bool { return t.hooksPresent() && (!t.shareTUN() || wgTUNPath(t.run)) }
	if check() {
		return true
	}
	time.Sleep(150 * time.Millisecond)
	return check()
}

func (t *Trial) hooksPresent() bool {
	for _, op := range t.plan() {
		if strings.Contains(op.undo, " -D PREROUTING ") || strings.Contains(op.undo, " -D FORWARD ") || strings.Contains(op.undo, " -D POSTROUTING ") {
			if _, err := t.run(strings.Replace(op.undo, " -D ", " -C ", 1)); err != nil {
				return false
			}
		}
	}
	return true
}

// One private policy table. Keep the existing Keenetic firewall decisions
// before our scoped FORWARD allowance. Prevent MASQUERADE to an unnumbered
// interface. The ingress rule is installed last and removed first.
func (t *Trial) planTUN(add func(string, string), rule func(string)) {
	for _, proto := range []string{"tcp", "udp"} {
		rule("-p " + proto + " -m set --match-set " + lease + " src -j MARK --set-mark " + mark)
	}
	route := " default dev " + probe.TUNName + " table " + table
	add("ip -4 route add"+route, "ip -4 route del"+route)
	policy := " pref " + table + " from " + t.source() + " iif br0 fwmark " + mark + " table " + table
	add("ip -4 rule add"+policy, "ip -4 rule del"+policy)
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
	t.addIngress(add, true)
	if t.shareTUN() {
		t.addShareTUN(add)
	}
}

// RX is written by Xray back to Linux. TX is traffic handed to the tunnel.
// Counts contain no URLs or client payloads.
func (t *Trial) TUNPackets() (tx, rx uint64, ok bool) {
	if !t.isTUN() || !(t.validTUNScope() || t.validNetwork()) || !probe.TUNUp() {
		return
	}
	for name, v := range map[string]*uint64{"tx": &tx, "rx": &rx} {
		b, e := os.ReadFile("/sys/class/net/" + probe.TUNName + "/statistics/" + name + "_packets")
		if e != nil {
			return
		}
		*v, e = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if e != nil {
			return
		}
	}
	return tx, rx, true
}

type tunTraffic struct {
	tx, rx uint64
	silent bool
}

func (s *tunTraffic) observe(tx, rx uint64) bool {
	if tx < s.tx || rx < s.rx {
		return false
	}
	if rx > s.rx {
		s.silent = false
	} else if tx > s.tx {
		if s.silent {
			return false
		}
		s.silent = true
	}
	s.tx, s.rx = tx, rx
	return true
}
func (t *Trial) healthyTUN(s *tunTraffic) error {
	tcp, udp, seen := t.counts()
	if !seen {
		return ErrHooks
	}
	tx, rx, ok := t.TUNPackets()
	// Linux can originate link traffic before a single client packet arrives.
	// Judge unanswered requests using only the two gated IPv4 counters.
	if !ok || (tcp+udp != 0 && tx == 0) || !s.observe(tcp+udp, rx) {
		return ErrCheck
	}
	return nil
}
