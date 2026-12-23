package keenetic

import (
	"beam2pk/internal/probe"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

const wgIngress = " -i " + shareDev + " -s " + shareCIDR
const wgPolicy = " pref " + table + " from " + shareCIDR + " iif " + shareDev + " fwmark " + mark + " table " + table
const wgJump = wgIngress + " -m set --match-set " + gate + " src -j " + chain

// Only direct traffic to the configured WAN can be forwarded without a live
// TUN lease. No access to either LAN, to the panel, or to the old WG server.
func shareRules() []stage {
	var out []stage
	add := func(tbl, base, args string) {
		cmd := "iptables -t " + tbl
		out = append(out, stage{cmd + " -I " + base + " 1" + args, cmd + " -D " + base + args})
	}
	add("filter", "INPUT", " -i "+shareDev+" -j DROP")
	add("filter", "FORWARD", " -i "+shareDev+" ! -o "+shareWAN+" -j DROP")
	add("filter", "FORWARD", " -o "+shareDev+" -j DROP")
	add("filter", "FORWARD", " -o "+shareDev+" -d "+shareCIDR+" -m state --state ESTABLISHED,RELATED -j ACCEPT")
	add("filter", "FORWARD", wgIngress+" -o "+shareWAN+" -j ACCEPT")
	for _, net := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"} {
		add("filter", "FORWARD", " -i "+shareDev+" -d "+net+" -j DROP")
	}
	for _, proto := range []string{"tcp", "udp"} {
		add("filter", "INPUT", wgIngress+" -d "+shareGW+"/32 -p "+proto+" --dport 53 -j ACCEPT")
	}
	add("nat", "POSTROUTING", " -s "+shareCIDR+" -o "+shareWAN+" -j MASQUERADE")
	add("filter", "INPUT", " -i "+shareWAN+" -p udp --dport "+strconv.Itoa(sharePort)+" -j ACCEPT")
	return out
}
func (s *Sharing) hasRule(op stage) bool {
	_, e := s.command(strings.Replace(op.undo, " -D ", " -C ", 1))
	return e == nil
}
func (s *Sharing) rulesPresent() bool {
	for _, op := range shareRules() {
		if !s.hasRule(op) {
			return false
		}
	}
	return true
}
func (s *Sharing) ensureRules() error {
	if s.rulesPresent() {
		return nil
	}
	// A partial NDM reload can delete a single deny or exception. Rebuild
	// only our exact rules in deterministic order while the link is down.
	if _, e := s.command("ip link set " + shareDev + " down"); e != nil {
		return ErrShare
	}
	tun := shareTUNAccept()
	keep := s.hasRule(tun)
	if keep {
		if _, e := s.command(tun.undo); e != nil {
			return ErrShare
		}
	}
	if s.removeRules() != nil {
		return ErrShare
	}
	for _, op := range shareRules() {
		if _, e := s.command(op.add); e != nil {
			return ErrShare
		}
	}
	if keep {
		if _, e := s.command(tun.add); e != nil {
			return ErrShare
		}
	}
	if !s.rulesPresent() {
		return ErrShare
	}
	return nil
}
func shareLinkUp() bool {
	n, e := net.InterfaceByName(shareDev)
	return e == nil && n.Flags&net.FlagUp != 0
}
func (s *Sharing) restore() error {
	if s.ensureRules() != nil {
		s.command("ip link set " + shareDev + " down")
		return ErrShare
	}
	if !shareLinkUp() {
		if _, e := s.command("ip link set " + shareDev + " up"); e != nil {
			return ErrShare
		}
	}
	return nil
}
func (s *Sharing) removeRules() error {
	ops := shareRules()
	var err error
	for i := len(ops) - 1; i >= 0; i-- {
		if s.hasRule(ops[i]) {
			if _, e := s.command(ops[i].undo); e != nil {
				err = ErrShare
			}
		}
	}
	return err
}
func shareSubnetFree(routes string) bool {
	pool := netip.MustParsePrefix(shareGW + "/30").Masked()
	for _, line := range strings.Split(routes, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := fields[0]
		if len(fields) > 1 && (name == "local" || name == "unreachable" || name == "blackhole" || name == "prohibit") {
			name = fields[1]
		}
		if ip, e := netip.ParseAddr(name); e == nil && pool.Contains(ip) {
			return false
		}
		if p, e := netip.ParsePrefix(name); e == nil && p.Bits() > 0 && p.Overlaps(pool) {
			return false
		}
	}
	return true
}
func (s *Sharing) setup() error {
	p, e := s.readPeer()
	if e != nil {
		return e
	}
	_, e = net.InterfaceByName(shareDev)
	if e == nil {
		if s.key(false) != nil || !s.owned() {
			return ErrShare
		}
		nets, e := s.command("ip -4 addr show dev " + shareDev)
		if e != nil || !strings.Contains(nets, "inet "+shareGW+"/30 ") {
			return ErrShare
		}
		if !s.matches(p) && !s.matches(sharePeerRecord{}) {
			return ErrShare
		}
		if s.restore() != nil {
			return ErrShare
		}
		if !s.matches(p) {
			return s.bind(p)
		}
		return nil
	}
	routes, e := s.command("ip -4 route show table all")
	if e != nil || !shareSubnetFree(routes) {
		return ErrShare
	}
	port, e := net.ListenPacket("udp4", ":"+strconv.Itoa(sharePort))
	if e != nil {
		return ErrShare
	}
	port.Close()
	if e = s.key(p.Public == ""); e != nil {
		return e
	}
	if _, e = s.command("ip link add dev " + shareDev + " type wireguard"); e != nil {
		return ErrShare
	}
	ok := false
	defer func() {
		if !ok {
			s.command("ip link del dev " + shareDev)
			s.removeRules()
		}
	}()
	for _, op := range []string{
		"wg set " + shareDev + " private-key " + filepath.Join(s.dir, shareKey) + " listen-port " + strconv.Itoa(sharePort),
		"ip link set " + shareDev + " mtu 1320",
		"ip address replace " + shareGW + "/30 dev " + shareDev,
	} {
		if _, e = s.command(op); e != nil {
			return ErrShare
		}
	}
	if !s.owned() || s.ensureRules() != nil {
		return ErrShare
	}
	if p.Public != "" && s.bind(p) != nil {
		return ErrShare
	}
	if _, e = s.command("ip link set " + shareDev + " up"); e != nil {
		return ErrShare
	}
	ok = true
	return nil
}

// EnableSharing is opt-in. Failure never prevents local panel access or
// interferes with another WireGuard interface.
func (t *Trial) EnableSharing(dir string) (*Sharing, error) {
	if t == nil || t.localOnly || !t.profiles || !shareFlag(dir) {
		return nil, nil
	}
	s, e := openSharing(dir)
	if e != nil {
		return nil, ErrShare
	}
	unlock, e := shareLock(dir)
	if e != nil {
		return nil, ErrShare
	}
	defer unlock()
	if s.setup() != nil {
		return nil, ErrShare
	}
	t.sharing = true
	return s, nil
}

// Called synchronously by the dedicated netfilter hook after NDM refreshes.
func ShareFirewall(dir string, remove bool) error {
	s, e := openSharing(dir)
	if e != nil {
		return ErrShare
	}
	unlock, e := shareLock(dir)
	if e != nil {
		return ErrShare
	}
	defer unlock()
	if s.key(false) != nil || !s.owned() {
		return ErrShare
	}
	if remove {
		if !s.matches(sharePeerRecord{}) || probe.TUNUp() {
			return ErrShare
		}
		if _, e = s.command("ip link del dev " + shareDev); e != nil {
			return ErrShare
		}
		return s.removeRules()
	}
	return s.restore()
}
func (t *Trial) shareTUN() bool {
	return t.sharing && t.policy != nil && t.policy.mode == "tun" && t.policy.scope == "home" && !t.client.IsValid()
}
func shareTUNDest() string {
	gates := " -m set --match-set " + gate + " src -m set --match-set " + lease + " src"
	return " -s " + shareCIDR + " -o " + probe.TUNName + " -m mark --mark " + mark + gates
}
func shareTUNAccept() stage {
	arg := " -i " + shareDev + shareTUNDest() + " -j ACCEPT"
	return stage{"iptables -t filter -I FORWARD 1" + arg, "iptables -t filter -D FORWARD" + arg}
}
func (t *Trial) addShareTUN(add func(string, string)) {
	add("ip -4 rule add"+wgPolicy, "ip -4 rule del"+wgPolicy)
	accept := shareTUNAccept()
	add(accept.add, accept.undo)
	nat := shareTUNDest() + " -j ACCEPT"
	add("iptables -t nat -I POSTROUTING 1"+nat, "iptables -t nat -D POSTROUTING"+nat)
	add("iptables -t mangle -A PREROUTING"+wgJump, "iptables -t mangle -D PREROUTING"+wgJump)
}
func wgTUNPath(run func(string) (string, error)) bool {
	path, e := run("ip -4 route get 192.0.2.8 from " + sharePeer + " iif " + shareDev + " mark " + mark)
	return e == nil && strings.Contains(path, "dev "+probe.TUNName+" ")
}
func (s *Sharing) tunActive() bool {
	if !wgTUNPath(s.command) {
		return false
	}
	for _, name := range []string{gate, lease} {
		if _, e := s.command("ipset test " + name + " " + sharePeer); e != nil {
			return false
		}
	}
	_, e := s.command("iptables -t mangle -C PREROUTING" + wgJump)
	return e == nil && s.hasRule(shareTUNAccept())
}
