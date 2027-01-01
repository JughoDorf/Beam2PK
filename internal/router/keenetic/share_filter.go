package keenetic

import (
	"beam2pk/internal/probe"
	"bytes"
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
func sharePolicy(wan string, strict bool) []stage {
	if !safeWANName(wan) {
		return nil
	}
	var out []stage
	add := func(tbl, base, args string) {
		cmd := "iptables -t " + tbl
		out = append(out, stage{cmd + " -I " + base + " 1" + args, cmd + " -D " + base + args})
	}
	add("filter", "INPUT", " -i "+shareDev+" -j DROP")
	if strict {
		// TODO(verify-on-router): only the lease-bound shareTUNAccept
		// installed at position 1 may precede this interface drop.
		add("filter", "FORWARD", " -i "+shareDev+" -j DROP")
	} else {
		add("filter", "FORWARD", " -i "+shareDev+" ! -o "+wan+" -j DROP")
	}
	add("filter", "FORWARD", " -o "+shareDev+" -j DROP")
	add("filter", "FORWARD", " -o "+shareDev+" -d "+shareCIDR+" -m state --state ESTABLISHED,RELATED -j ACCEPT")
	if !strict {
		add("filter", "FORWARD", wgIngress+" -o "+wan+" -j ACCEPT")
	}
	for _, net := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"} {
		add("filter", "FORWARD", " -i "+shareDev+" -d "+net+" -j DROP")
	}
	for _, proto := range []string{"tcp", "udp"} {
		add("filter", "INPUT", wgIngress+" -d "+shareGW+"/32 -p "+proto+" --dport 53 -j ACCEPT")
	}
	if !strict {
		add("nat", "POSTROUTING", " -s "+shareCIDR+" -o "+wan+" -j MASQUERADE")
	}
	add("filter", "INPUT", " -i "+wan+" -p udp --dport "+strconv.Itoa(sharePort)+" -j ACCEPT")
	return out
}
func (s *Sharing) hasRule(op stage) bool {
	return s.ruleCheck(op) == nil
}
func shareCheckLine(op stage) string {
	return strings.Replace(op.undo, " -D ", " -C ", 1)
}

// On an idle Hopper iptables 1.4.21 rejects -C before looking up the
// rule if either of the two temporary TUN sets has already been removed.
// A referenced set cannot be destroyed while the rule exists. This says
// nothing about the WAN listener, isolation, NAT or any other rule.
func missingShareCheck(line string, status int, diag []byte) bool {
	if status == 1 {
		return len(diag) == 0 || bytes.Contains(diag, []byte("Bad rule (does a matching rule exist in that chain?)"))
	}
	if status != 2 || line != shareCheckLine(shareTUNAccept()) {
		return false
	}
	first, rest, _ := strings.Cut(string(diag), "\n")
	if tail := strings.TrimSpace(rest); tail != "" && tail != "Try `iptables -h' or 'iptables --help' for more information." {
		return false
	}
	version, msg, ok := strings.Cut(first, ": Set ")
	v, prefix := strings.CutPrefix(version, "iptables v")
	if !ok || !prefix || v == "" || strings.Trim(v, "0123456789.") != "" {
		return false
	}
	return msg == gate+" doesn't exist." || msg == lease+" doesn't exist."
}

const shareNATList = "iptables -t nat -S POSTROUTING"
const shareNATPrefix = "iptables -t nat -C POSTROUTING -s " + shareCIDR + " -o "

// On the Hopper, iptables 1.4.21 can also return ENOENT when only
// the requested MASQUERADE rule is missing. Never treat it as absence
// without a successful independent listing of this built-in chain.
func ambiguousShareNAT(line string, status int, diag []byte) bool {
	if status != 1 || strings.TrimSpace(string(diag)) != "iptables: No chain/target/match by that name." {
		return false
	}
	dev, ok := strings.CutPrefix(line, shareNATPrefix)
	wan, end := strings.CutSuffix(dev, " -j MASQUERADE")
	return ok && end && safeWANName(wan)
}

func checkListedShareNAT(line, listing string) error {
	header, rules, _ := strings.Cut(listing, "\n")
	if header != "-P POSTROUTING ACCEPT" && header != "-P POSTROUTING DROP" {
		return ErrShare
	}
	if rules == "" {
		return errNoShareRule
	}
	want := "-A POSTROUTING " + strings.TrimPrefix(line, "iptables -t nat -C POSTROUTING ")
	found := false
	for row := range strings.SplitSeq(rules, "\n") {
		if !strings.HasPrefix(row, "-A POSTROUTING ") {
			return ErrShare
		}
		if row == want {
			if found {
				return ErrShare
			}
			found = true
		} else if strings.Contains(row, sharePeer) && strings.Contains(row, "MASQUERADE") {
			// Do not adopt a foreign rule or add a second WAN permission.
			return ErrShare
		}
	}
	if found {
		return nil
	}
	return errNoShareRule
}

func (s *Sharing) ruleCheck(op stage) error {
	line := shareCheckLine(op)
	_, e := s.command(line)
	if e == errCheckShareNAT {
		listing, err := s.command(shareNATList)
		if err != nil {
			return ErrShare
		}
		return checkListedShareNAT(line, listing)
	}
	return e
}
func (s *Sharing) rulesPresent(wan string) bool {
	if !safeWANName(wan) {
		return false
	}
	strict := s.Guarded()
	for _, op := range sharePolicy(wan, strict) {
		if !s.hasRule(op) {
			return false
		}
	}
	for _, op := range sharePolicy(wan, !strict) {
		if uniqueShareRule(op) && s.ruleCheck(op) != errNoShareRule {
			return false
		}
	}
	return true
}
func shareLinkUp() bool {
	n, e := net.InterfaceByName(shareDev)
	return e == nil && n.Flags&net.FlagUp != 0
}

// Called under shareLock only after checking ownership of b2wg0. A missing
// WAN is a normal boot state. Keep this peer down until the next NDM event,
// with no background watcher and no changes to the home VPN or WAN itself.
func (s *Sharing) restore() (err error) {
	defer func() {
		if err != nil {
			s.command("ip link set " + shareDev + " down")
		}
	}()
	old, e := s.previousWAN()
	if e != nil {
		return ErrShare
	}
	up, detected := s.discover()
	if detected != nil || !safeWANName(up.name) {
		if s.linkUp() {
			if _, e = s.command("ip link set " + shareDev + " down"); e != nil {
				return ErrShare
			}
		}
		if old != "" {
			if s.clearPolicy(old) != nil || s.rememberWAN("") != nil {
				return ErrShare
			}
		}
		return nil
	}
	wan := up.name
	if old != wan || !s.rulesPresent(wan) {
		if _, e := s.command("ip link set " + shareDev + " down"); e != nil {
			return ErrShare
		}
		if old != wan {
			// An exact existing listener on an unclaimed interface is a
			// conflict. Never adopt or remove it on a later rollback.
			ops := sharePolicy(wan, true)
			if s.ruleCheck(ops[len(ops)-1]) != errNoShareRule {
				if old != "" {
					_ = s.removeRules()
				}
				return ErrShare
			}
		}
		if e := s.rebuild(old, wan); e != nil {
			return e
		}
	} else if _, e := s.lastWAN(); e != nil {
		// First upgrade of a confirmed legacy installation, without a flap.
		if s.rememberWAN(wan) != nil {
			return ErrShare
		}
	}
	// Do not commit a snapshot spanning a route change. The last binding
	// stays available to the next hook even if the rebuild was interrupted.
	if check, e := s.currentWAN(); e != nil || check.name != wan {
		if s.linkUp() {
			if _, e := s.command("ip link set " + shareDev + " down"); e != nil {
				return ErrShare
			}
		}
		if s.clearPolicy(wan) != nil || s.rememberWAN("") != nil {
			return ErrShare
		}
		return nil
	}
	if !s.linkUp() {
		if _, e := s.command("ip link set " + shareDev + " up"); e != nil {
			return ErrShare
		}
	}
	return nil
}

func (s *Sharing) rebuild(old, wan string) (err error) {
	tun := shareTUNAccept()
	if check := s.ruleCheck(tun); check != nil && check != errNoShareRule {
		return ErrShare
	} else if check == nil {
		if _, e := s.command(tun.undo); e != nil {
			return ErrShare
		}
		defer func() {
			if _, e := s.command(tun.add); e != nil {
				err = ErrShare
			}
		}()
	}
	if old != "" && s.clearPolicy(old) != nil {
		return ErrShare
	}
	// Remember before the first insertion, so partial applications can be
	// cleaned up even if the process is killed. Writes go exclusively to /tmp.
	if old != wan {
		if s.rememberWAN(wan) != nil {
			return ErrShare
		}
	} else if _, e := s.lastWAN(); e != nil && s.rememberWAN(wan) != nil {
		return ErrShare
	}
	for _, op := range sharePolicy(wan, s.Guarded()) {
		if _, e := s.command(op.add); e != nil {
			_ = s.clearPolicy(wan)
			return ErrShare
		}
	}
	if !s.rulesPresent(wan) {
		return ErrShare
	}
	return nil
}

func (s *Sharing) removeRules() error {
	old, e := s.previousWAN()
	if e != nil {
		return ErrShare
	}
	if old == "" {
		return nil
	}
	if s.clearPolicy(old) != nil {
		return ErrShare
	}
	return s.rememberWAN("")
}

func (s *Sharing) clearPolicy(wan string) error {
	if !safeWANName(wan) {
		return ErrShare
	}
	ops := sharePolicy(wan, false)
	for _, op := range sharePolicy(wan, true) {
		if uniqueShareRule(op) {
			ops = append(ops, op)
		}
	}
	for i := len(ops) - 1; i >= 0; i-- {
		switch s.ruleCheck(ops[i]) {
		case errNoShareRule:
			continue
		case nil:
			if _, e := s.command(ops[i].undo); e != nil {
				return ErrShare
			}
			if (uniqueShareRule(ops[i]) || strings.Contains(ops[i].add, " --dport "+strconv.Itoa(sharePort)+" ")) && s.ruleCheck(ops[i]) != errNoShareRule {
				return ErrShare
			}
		default:
			return ErrShare
		}
	}
	return nil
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
	claimed := false
	defer func() {
		if !ok {
			s.command("ip link del dev " + shareDev)
			if claimed {
				s.removeRules()
			}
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
	if !s.owned() {
		return ErrShare
	}
	// A newly created link cannot own a legacy port rule.
	s.legacy = false
	claimed = true
	if p.Public != "" && s.bind(p) != nil {
		return ErrShare
	}
	if s.restore() != nil {
		return ErrShare
	}
	ok = true
	return nil
}

// EnableSharing is opt-in. Failure never prevents local panel access or
// interferes with another WireGuard interface.
func (t *Trial) EnableSharing(dir string) (*Sharing, error) {
	if t == nil || t.localOnly || !t.profiles {
		return nil, nil
	}
	if _, enabled := shareFlag(dir); !enabled {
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
		if _, e = s.command("ip link set " + shareDev + " down"); e != nil || s.removeRules() != nil {
			return ErrShare
		}
		if _, e = s.command("ip link del dev " + shareDev); e != nil {
			return ErrShare
		}
		return nil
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
	return e == nil && tunLookup(path)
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
