// Package keenetic owns only ephemeral Beam2PK trial resources. Never flush
// system chains, persist a hook or touch the existing XKeen service.
package keenetic

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"beam2pk/internal/probe"
)

const (
	chain = "B2PK_TRIAL"
	gate  = "b2pk_trial_gate"
	lease = "b2pk_trial_live"
	mark  = "0x4250"
	table = "218"
)

var ErrConflict = errors.New("Конфликт настроек. Проверьте br0, IPv6, запущенные службы и таблицу 218.")
var ErrHomeIPv6 = fmt.Errorf("На br0 есть IPv6. Перехват охватывает только IPv4, часть трафика может пройти мимо VPN. %w", ErrConflict)
var ErrNetfilter = fmt.Errorf("Проверьте ip, iptables и ipset в /opt/sbin. %w", ErrConflict)
var ErrTProxy = fmt.Errorf("Не удалось установить правило TPROXY для TCP или UDP. Проверьте модули Netfilter. %w", ErrConflict)
var ErrCleanup = errors.New("Проверьте очистку временных правил. Перехват ограничен таймером ipset.")
var ErrCheck = errors.New("Проверка соединения прервана. Тест остановлен.")

// A profile must never inherit country exclusions from the legacy adapter.
// Only an explicit regional policy may opt back in for its own session.
func (t *Trial) UseProfiles() {
	t.profiles = true
	t.ruFile, t.loadDirect, t.regionBase = "", nil, nil
}

func (t *Trial) Profiles() bool { return t != nil && t.profiles }

type Trial struct {
	rejectQUIC bool
	overlay    []string
	sharing    bool
	policy     *networkPolicy
	client     netip.Addr
	tunMAC     string
	profiles   bool
	directTCP  []netip.Prefix
	localOnly  bool
	scope      string
	ruFile     string
	regionBase *Trial // immutable scope before binding the optional session list
	loadDirect func(context.Context, string) error
	run        func(string) (string, error)
}

// ForClient narrows a timed trial to the address of the authenticated LAN
// connection. Keep the original scope for bridge and conflict checks.
func (t *Trial) ForClient(ip netip.Addr) (*Trial, error) {
	if t == nil || t.localOnly || t.tunMAC != "" || t.policy != nil {
		return nil, ErrConflict
	}
	home, err := netip.ParsePrefix(t.scope)
	if err != nil || !HomeClient(home, ip) {
		return nil, ErrConflict
	}
	one := *t
	one.client = ip
	return &one, nil
}

func (t *Trial) source() string {
	if t.client.IsValid() {
		return netip.PrefixFrom(t.client, 32).String()
	}
	return t.scope
}

// Local never requires a bridge, TPROXY, ipset, or permission to edit routes.
// Its zero network privileges are enforced again in apply, not only in the UI.
func Local() *Trial              { return &Trial{localOnly: true} }
func (t *Trial) LocalOnly() bool { return t != nil && t.localOnly }

func New() (*Trial, error) {
	return newTrial(false)
}

// Keep the authenticated IPv4 management surface available on dual-stack
// bridges. Admission, capture and renewal still use the strict home check.
func NewPanel() (*Trial, error) {
	return newTrial(true)
}

func newTrial(panel bool) (*Trial, error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil, ErrConflict
	}
	scope, e := home()
	if panel && errors.Is(e, ErrHomeIPv6) {
		prefix, err := HomeIPv4()
		if err != nil {
			return nil, err
		}
		scope, e = prefix.Masked().String(), nil
	}
	if e != nil {
		return nil, e
	}
	t := &Trial{scope: scope, run: execute}
	if exe, err := os.Executable(); err == nil {
		path := filepath.Join(filepath.Dir(exe), "rules", "ru-lan.txt")
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
			t.ruFile = path
			t.loadDirect = restoreDirect
		}
	}
	return t, nil
}

func home() (string, error) {
	iface, e := net.InterfaceByName("br0")
	if e != nil || iface.Flags&net.FlagUp == 0 {
		return "", ErrConflict
	}
	list, e := iface.Addrs()
	if e != nil {
		return "", ErrConflict
	}
	return captureScope(list)
}

func captureScope(list []net.Addr) (string, error) {
	var scope string
	for _, a := range list {
		p, e := netip.ParsePrefix(a.String())
		if e != nil {
			return "", ErrConflict
		}
		if p.Addr().IsLinkLocalUnicast() {
			continue
		}
		if p.Addr().Is6() {
			return "", ErrHomeIPv6
		}
		if !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 16 || p.Bits() > 30 || scope != "" {
			return "", ErrConflict
		}
		scope = p.Masked().String()
	}
	if scope == "" {
		return "", ErrConflict
	}
	return scope, nil
}

func execute(line string) (string, error) {
	return executeContext(context.Background(), line)
}

// On fresh Linux 6.12, iproute2 reports an unallocated table as ENOENT.
// Only this exact diagnostic for an empty read of our own table is absence.
// A busy, truncated or denied lookup must still fail closed.
func unallocatedTable(line string, status, size int, diagnostic string) bool {
	return line == "ip -4 route show table "+table && status == 2 && size == 0 &&
		diagnostic == "Error: ipv4: FIB table does not exist.\nDump terminated\n"
}

func executeContext(parent context.Context, line string) (string, error) {
	return executeOperation(parent, line, false)
}

func executeOperation(parent context.Context, line string, shareCheck bool) (string, error) {
	argv := strings.Fields(line)
	if len(argv) < 2 {
		return "", ErrConflict
	}
	switch argv[0] {
	case "ip", "ipset", "iptables":
	default:
		return "", ErrConflict
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	run := func(args []string) ([]byte, bool, error) {
		cmd := exec.CommandContext(ctx, "/opt/sbin/"+argv[0], args...)
		if statusOnly(argv) {
			return nil, false, cmd.Run()
		}
		if argv[0] == "iptables" && (len(argv) < 4 || argv[1] != "-t" ||
			argv[3] != "-C" && argv[3] != "-S" && argv[3] != "-nvx") {
			// Leave mutations and their bounded diagnostics unchanged.
			b, err := cmd.Output()
			var exit *exec.ExitError
			return b, errors.As(err, &exit) && bytes.Contains(exit.Stderr, []byte("xtables lock")), err
		}
		// Capture only the missing-table and xtables lock diagnostics.
		var out, diag bytes.Buffer
		if argv[0] == "iptables" {
			cmd.Stderr = &limitedListing{dst: &diag, limit: 4096, diagnostic: true}
		} else if line == "ip -4 route show table "+table {
			cmd.Stderr = &limitedListing{dst: &diag, limit: 256}
		}
		switch {
		case len(argv) > 3 && argv[0] == "iptables" && argv[1] == "-t" && argv[3] == "-C":
			// Nothing on stdout is used to decide rule membership.
		case line == ingressList || line == shareNATList:
			cmd.Stdout = &limitedListing{dst: &out, limit: 32 << 10}
		case line == "ipset save "+gate || line == "ipset save "+lease:
			cmd.Stdout = &limitedListing{dst: &out, limit: 2048}
		default:
			cmd.Stdout = &out
		}
		err := cmd.Run()
		var exit *exec.ExitError
		// A busy or unavailable filter is not proof that a WAN permission
		// has been removed. Only classify a completed WireGuard rule check.
		if shareCheck && ctx.Err() == nil && errors.As(err, &exit) && missingShareCheck(line, exit.ExitCode(), diag.Bytes()) {
			return nil, false, errNoShareRule
		}
		if shareCheck && ctx.Err() == nil && errors.As(err, &exit) && ambiguousShareNAT(line, exit.ExitCode(), diag.Bytes()) {
			return nil, false, errCheckShareNAT
		}
		if argv[0] == "ip" && ctx.Err() == nil && errors.As(err, &exit) && unallocatedTable(line, exit.ExitCode(), out.Len(), diag.String()) {
			return nil, false, nil
		}
		locked := argv[0] == "iptables" && errors.As(err, &exit) && bytes.Contains(diag.Bytes(), []byte("xtables lock"))
		return out.Bytes(), locked, err
	}
	b, locked, err := run(argv[1:])
	// Old Entware iptables fails immediately when the firmware is updating
	// the firewall. Only this error guarantees the operation never ran.
	// Keep both calls inside the original deadline, including the lock wait.
	if locked && ctx.Err() == nil {
		b, _, err = run(append([]string{"-w"}, argv[1:]...))
	}
	if err != nil {
		if err == errNoShareRule || err == errCheckShareNAT {
			return "", err
		}
		if argv[0] == "ipset" && argv[1] == "test" {
			// A command that did not start or was killed produced no
			// verdict. Never retry a completed negative membership test.
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() < 0 {
				return "", ErrGateRead
			}
		}
		return "", fmt.Errorf("Не выполнена проверка или операция %s %s.", argv[0], argv[1])
	}
	return strings.TrimSpace(string(b)), nil
}

// Never parse a truncated listing. ReadFrom also lets os/exec copy a small
// response without allocating a separate large scratch buffer per pipe.
type limitedListing struct {
	dst        *bytes.Buffer
	limit      int
	diagnostic bool // Long warnings must not turn a successful -C into a failure.
}

func (w *limitedListing) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.dst.Len() {
		if w.diagnostic {
			w.dst.Write(p[:w.limit-w.dst.Len()])
			return len(p), nil
		}
		return 0, io.ErrShortWrite
	}
	return w.dst.Write(p)
}

func (w *limitedListing) ReadFrom(r io.Reader) (int64, error) {
	n, err := w.dst.ReadFrom(io.LimitReader(r, int64(w.limit-w.dst.Len()+1)))
	if w.dst.Len() > w.limit {
		if w.diagnostic {
			w.dst.Truncate(w.limit)
			if err != nil {
				return n, err
			}
			m, e := io.Copy(io.Discard, r)
			return n + m, e
		}
		return n, io.ErrShortWrite
	}
	return n, err
}

// Keep iptables diagnostics for the one lock-specific retry.
func statusOnly(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	switch argv[0] {
	case "ipset":
		switch argv[1] {
		case "test", "add", "create", "destroy", "flush":
			return true
		case "-exist":
			return len(argv) > 2 && argv[2] == "add"
		}
	case "ip":
		return len(argv) > 3 && argv[1] == "-4" && (argv[2] == "route" || argv[2] == "rule") &&
			(argv[3] == "add" || argv[3] == "del")
	}
	return false
}

// Refuse to coexist with production interception. Check at the time of use.
func (t *Trial) Available() error { return t.available(false) }

// Read-only prerequisites for the connection form and fresh admission.
// The absence of a loaded TPROXY target does not prove it cannot autoload.
// Actual forwarding is authorized only after installation and verification.
func (t *Trial) ModeBlocker(mode string, mihomo bool) error {
	if t == nil || t.localOnly || mode != "tun" && mode != "tproxy" {
		return ErrConflict
	}
	scope, err := home()
	if err != nil {
		return err
	}
	if scope != t.scope {
		return ErrConflict
	}
	for _, path := range []string{"/opt/sbin/ip", "/opt/sbin/iptables", "/opt/sbin/ipset"} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return ErrNetfilter
		}
	}
	if mode == "tun" {
		return probe.CheckTUN(mihomo)
	}
	return nil
}

// Before starting a second process even loopback-only measurements must
// reject existing proxy cores. During Run our own b2core is expected.
func (t *Trial) BeforeStart() error { return t.available(true) }
func (t *Trial) available(starting bool) error {
	if _, e := os.Stat("/tmp/.xkeen/ready"); !os.IsNotExist(e) {
		return ErrConflict
	}
	// Process order is irrelevant. Avoid sorting and allocating DirEntry
	// objects and a fresh ReadFile buffer per PID on every lease renewal.
	if processConflict(starting) {
		return ErrConflict
	}
	if t.localOnly {
		return nil
	}
	scope, e := home()
	if e != nil {
		return e
	}
	if scope != t.scope {
		return ErrConflict
	}
	return nil
}

// Bound temporary storage even on routers with many threads and services.
// Always take a fresh snapshot and stop at the first conflicting process.
func processConflict(starting bool) bool {
	proc, err := os.Open("/proc")
	if err != nil {
		return true
	}
	defer proc.Close()
	var comm [64]byte
	for {
		names, err := proc.Readdirnames(32)
		if err != nil && err != io.EOF {
			return true
		}
		for _, name := range names {
			if name[0] < '0' || name[0] > '9' {
				continue
			}
			f, e := os.Open("/proc/" + name + "/comm")
			if e != nil {
				continue // A short-lived process may have exited.
			}
			n, _ := f.Read(comm[:])
			f.Close()
			switch strings.TrimSpace(string(comm[:n])) {
			case "b2core", "b2xcore":
				if starting {
					return true
				}
			case "mihomo", "xray", "sing-box":
				return true
			}
		}
		if err == io.EOF {
			return false
		}
	}
}

type stage struct{ add, undo string }

var bypassDestinations = [...]string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"}

func (t *Trial) plan() []stage {
	// Reserve the shared chain, ingress, core-specific outputs and the
	// optional set/rule pairs in one allocation. No retained plan at idle.
	size := 8 + len(bypassDestinations) + len(t.overlay)
	if t.policy != nil && len(t.policy.sources) > 0 {
		size += len(t.policy.sources)
	} else {
		size++
	}
	if t.isTUN() {
		size += 3
		if t.rejectQUIC {
			size += 2
		}
		if t.shareTUN() {
			size += 4
		}
	}
	if t.ruFile != "" {
		size += 2
	}
	if len(t.directTCP) > 0 {
		size += 2
	}
	ops := make([]stage, 0, size)
	add := func(create, remove string) { ops = append(ops, stage{create, remove}) }
	// Do not create the packet gates if the optional list cannot be
	// validated or loaded. The successful plan removes the set last.
	if t.ruFile != "" {
		add(ruCreate, ruDestroy)
	}
	for _, name := range []string{gate, lease} {
		add("ipset create "+name+gateSpec, "ipset destroy "+name)
	}
	if len(t.directTCP) > 0 {
		add(profileCreate, "ipset destroy "+profileSet)
	}
	const m = "iptables -t mangle "
	add(m+"-N "+chain, m+"-X "+chain)
	appendRule := func(rule string) { add(m+"-A "+chain+" "+rule, m+"-D "+chain+" "+rule) }
	appendRule("-m addrtype --dst-type LOCAL -j RETURN")
	for _, dst := range bypassDestinations {
		appendRule("-d " + dst + " -j RETURN")
	}
	for _, rule := range t.overlay {
		appendRule(rule)
	}
	if t.ruFile != "" {
		appendRule(t.regionRule())
	}
	if len(t.directTCP) > 0 {
		appendRule("-p tcp -m set --match-set " + profileSet + " dst -j RETURN")
	}
	if t.isTUN() {
		t.planTUN(add, appendRule)
		return ops
	}
	for _, proto := range []string{"tcp", "udp"} {
		appendRule(fmt.Sprintf("-p %s -m set --match-set %s src -j TPROXY --on-ip 127.0.0.1 --on-port %d --tproxy-mark %s", proto, lease, probe.TrialPort, mark))
	}
	// The isolated table and br0 jump are shared with the verified timed trial.
	route := " local default dev lo table " + table
	add("ip -4 route add"+route, "ip -4 route del"+route)
	rule := " pref " + table + " iif br0 fwmark " + mark + " table " + table
	add("ip -4 rule add"+rule, "ip -4 rule del"+rule)
	if t.rejectQUIC {
		t.planQUIC(add)
	}
	t.addIngress(add, false)
	return ops
}

func (t *Trial) conflicts() error {
	return t.checkRules(false)
}

// Only inspect reserved objects. Include TUN outputs even when the last
// attempted mode is unknown. This does not run cleanup or change rules.
func (t *Trial) CheckDetached() error {
	if t == nil || t.run == nil || t.localOnly {
		return ErrCleanup
	}
	copy := *t
	copy.policy = &networkPolicy{mode: "tun"}
	if copy.conflicts() != nil {
		return ErrCleanup
	}
	return nil
}

func (t *Trial) checkRules(repair bool) error {
	if t.isTUN() {
		for _, q := range []string{"iptables -t filter -S FORWARD", "iptables -t nat -S POSTROUTING"} {
			out, e := t.run(q)
			if e != nil || strings.Contains(out, probe.TUNName) {
				return ErrConflict
			}
		}
	}
	for _, q := range []struct {
		line     string
		reserved []string
	}{
		{"ip -4 rule show", []string{"\n" + table + ":", "lookup " + table, mark}},
		{"ip -4 route show table " + table, nil},
		{"iptables -t mangle -S", []string{chain, mark}},
		{"ipset list -n", []string{gate, lease, ruSet, profileSet}},
	} {
		out, e := t.run(q.line)
		if e != nil || q.reserved == nil && out != "" {
			return ErrConflict
		}
		for _, word := range q.reserved {
			if strings.Contains("\n"+out, word) {
				if repair && (q.line == "iptables -t mangle -S" || q.line == "ipset list -n") {
					if t.removeEmptyRules() {
						return t.conflicts()
					}
					return errRulesBusy
				}
				return ErrConflict
			}
		}
	}
	return nil
}

// Dry mode tests only detached objects with empty sets. It never adds a
// policy route, an ip rule or a PREROUTING jump.
func (t *Trial) apply(ctx context.Context, dry bool, body func() error) error {
	return t.install(ctx, dry, body, nil)
}
func (t *Trial) install(ctx context.Context, dry bool, body func() error, retain *bool) (err error) {
	if t.ruFile != "" && (t.loadDirect == nil || t.isTUN() && (t.regionBase == nil || !t.validNetwork())) {
		return ErrConflict
	}
	if t.localOnly || t.tunMAC != "" && !t.validTUNScope() || t.policy != nil && !t.validNetwork() || retain != nil && t.client.IsValid() && t.policy == nil && !t.validTUNScope() {
		return ErrConflict
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = t.checkRules(!dry); err != nil {
		return err
	}
	// The successful prefix of the plan is the rollback log. Never
	// remove an object whose create command failed.
	ops := t.plan()
	applied := 0
	defer func() {
		if retain != nil && *retain && err == nil {
			return
		}
		// A partial first renewal could already have admitted LAN
		// traffic. Only a complete plan owns both gates and all hooks.
		if retain != nil && applied == len(ops) {
			t.closeGates()
		}
		failed := false
		for i := applied - 1; i >= 0; i-- {
			if t.undo(ops[i].undo) != nil {
				failed = true
			}
		}
		// A command can time out after the kernel accepted the change.
		// Undo only acknowledged writes, then inspect the resulting state
		// even if every undo succeeded. Never delete an unowned object.
		if dry && failed || !dry && t.checkRules(failed) != nil {
			err = ErrCleanup
		}
	}()
	for _, op := range ops {
		if dry && strings.HasPrefix(op.add, "ip -4") {
			if _, _, ok := t.counts(); !ok {
				return errors.New("Не удалось прочитать счётчики теста.")
			}
			// Validate timeouts on an unreferenced set with a documentation prefix.
			if _, e := t.run("ipset -exist add " + lease + " 192.0.2.0/24 timeout 1"); e != nil {
				return e
			}
			if _, e := t.run("ipset test " + lease + " 192.0.2.2"); e != nil {
				return e
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1600 * time.Millisecond):
			}
			if _, e := t.run("ipset test " + lease + " 192.0.2.2"); e == nil {
				return errors.New("Таймер ipset не сработал.")
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if op.add == ruCreate && t.regionBase != nil {
			// The managed loader validates before creating the set and
			// rolls back an incomplete restore. Only retain a complete set.
			if e := t.loadDirect(ctx, t.ruFile); e != nil {
				return e
			}
			applied++
			continue
		}
		if _, e := t.run(op.add); e != nil {
			if strings.Contains(op.add, " -j TPROXY ") {
				return ErrTProxy
			}
			if op.add == ruCreate || op.add == "iptables -t mangle -A "+chain+" "+t.regionRule() {
				return errIPList
			}
			return e
		}
		applied++
		if op.add == profileCreate {
			if e := t.restoreProfile(ctx); e != nil {
				return e
			}
		}
		if op.add == ruCreate {
			if e := t.loadDirect(ctx, t.ruFile); e != nil {
				return e
			}
		}
	}
	if dry {
		return ErrConflict
	}
	return body()
}
func (t *Trial) undo(cmd string) error {
	if _, err := t.run(cmd); err == nil {
		return nil
	}
	// A temporary lock can leave a reference that blocks the later chain
	// and set deletes. Retry only an exact rule we just installed, once.
	if strings.HasPrefix(cmd, "iptables ") && strings.Contains(cmd, " -D ") {
		if _, e := t.run(strings.Replace(cmd, " -D ", " -C ", 1)); e == nil {
			if _, e = t.run(cmd); e == nil {
				return nil
			}
		}
	}
	// Linux deletes the interface route when Xray exits first.
	if t.isTUN() && strings.HasPrefix(cmd, "ip -4 route del ") {
		if out, err := t.run("ip -4 route show table " + table); err == nil && out == "" {
			return nil
		}
	}
	return ErrCleanup
}
func (t *Trial) Dry(ctx context.Context) error { return t.apply(ctx, true, nil) }

func (t *Trial) counts() (uint64, uint64, bool) {
	return t.readCounts(nil)
}

// Optional observation only. The regional RETURN counter must never count
// as a TPROXY or MARK packet, a health signal or a reason to interrupt forwarding.
type regionCounter struct {
	packets uint64
	known   bool
}

func (t *Trial) readCounts(region *regionCounter) (uint64, uint64, bool) {
	return t.packetCounts(region, nil)
}

func (t *Trial) packetCounts(region *regionCounter, excluded *uint64) (uint64, uint64, bool) {
	raw, e := t.run("iptables -t mangle -nvx -L " + chain)
	if e != nil {
		return 0, 0, false
	}
	var tcp, udp uint64
	var seen, overlay int
	var regionSeen bool
	target := "TPROXY"
	tun := t.isTUN()
	if tun {
		target = "MARK"
	}
	hasOverlay := len(t.overlay) != 0
	readRegion := t.ruFile != "" && (region != nil || tun && hasOverlay)
	quic := tun && t.rejectQUIC
	needDevice := hasOverlay || tun && readRegion || quic
	var skipped uint64
	tail := false
	// Counters are read on every renewal. Do not retain or split the long
	// per-rule match descriptions. Only bridge exceptions need the device.
	for line := range strings.Lines(raw) {
		var f [6]string
		fields := 0
		for word := range strings.FieldsSeq(line) {
			f[fields] = word
			fields++
			if fields == len(f) || fields == 4 && (f[2] != "RETURN" || !needDevice) {
				break
			}
		}
		if quic && seen == 3 && fields != 0 {
			// The only admissible line after both MARKs is the final
			// LAN accounting rule. Never subtract WG or overlay traffic.
			if tail || fields != 6 || f[2] != "RETURN" || f[3] != "udp" || f[5] != "br0" ||
				!quicCounterLine(line) {
				return 0, 0, false
			}
			n, err := strconv.ParseUint(f[0], 10, 64)
			if err != nil || n > udp {
				return 0, 0, false
			}
			skipped, tail = n, true
			continue
		}
		// The TUN region rule also uses br0. Keep it separate from
		// overlay accounting even on check-only reads without a sample.
		if readRegion && f[2] == "RETURN" && strings.Contains(line, ruSet) {
			if region != nil {
				n, err := strconv.ParseUint(f[0], 10, 64)
				region.packets = n
				region.known = !regionSeen && seen == 0 && err == nil && (f[3] == "all" || f[3] == "0") &&
					(!tun || f[5] == "br0") && strings.HasSuffix(strings.TrimSpace(line), " match-set "+ruSet+" dst")
				regionSeen = true
			}
			continue
		}
		if hasOverlay && fields == 6 && f[2] == "RETURN" && f[5] == "br0" && seen == 0 {
			overlay++
		}
		if f[2] != target {
			continue
		}
		n, e := strconv.ParseUint(f[0], 10, 64)
		if e != nil {
			return 0, 0, false
		}
		switch f[3] {
		case "tcp":
			if seen&1 != 0 {
				return 0, 0, false
			}
			tcp = n
			seen |= 1
		case "udp":
			if seen&2 != 0 {
				return 0, 0, false
			}
			udp = n
			seen |= 2
		default:
			return 0, 0, false
		}
	}
	if excluded != nil {
		*excluded = skipped
	}
	return tcp, udp - skipped, seen == 3 && overlay == len(t.overlay) && quic == tail
}

// Only called synchronously from one explicit, cancellable 35 s request.
// A fixed non-renewable kernel deadline AND a shorter health lease are
// required for every packet. An interrupted controller cannot leave LAN captive.
func (t *Trial) Run(ctx context.Context, healthy func(context.Context) bool, report func(uint64, uint64, bool)) (err error) {
	return t.runTimed(ctx, healthy, report, nil)
}

func (t *Trial) RunTUN(ctx context.Context, healthy func(context.Context) bool, report func(uint64, uint64, bool), started func() error) error {
	if t == nil || !t.validTUNScope() {
		return ErrConflict
	}
	return t.runTimed(ctx, healthy, report, started)
}

func (t *Trial) runTimed(ctx context.Context, healthy func(context.Context) bool, report func(uint64, uint64, bool), started func() error) error {
	if t.localOnly || t.policy != nil || t.Available() != nil {
		return ErrConflict
	}
	return t.apply(ctx, false, func() (out error) {
		if ctx.Err() != nil || t.Available() != nil || t.tunMAC != "" && !t.tunPath() {
			return ErrConflict
		}
		var traffic tunTraffic
		until := time.Now().Add(35 * time.Second)
		if _, e := t.run("ipset add " + gate + " " + t.source() + " timeout 35"); e != nil {
			return e
		}
		defer func() {
			if _, e := t.run("ipset flush " + gate); e != nil {
				out = ErrCleanup
			}
			report(t.counts())
		}()
		var renewBy time.Time
		for i := 0; i < 5; i++ {
			if ctx.Err() != nil || t.tunMAC != "" && i > 0 && !t.tunPath() {
				return ErrCheck
			}
			now := time.Now()
			if ctx.Err() != nil || !now.Before(until) || (i > 0 && !now.Before(renewBy)) {
				return ErrCheck
			}
			renewBy = now.Add(11 * time.Second)
			if _, e := t.run("ipset -exist add " + lease + " " + t.source() + " timeout 12"); e != nil {
				return e
			}
			next := time.Now().Add(7 * time.Second)
			if i == 0 && started != nil && started() != nil {
				return ErrCheck
			}
			select {
			case <-ctx.Done():
				return ErrCheck
			case <-time.After(min(2*time.Second, time.Until(until))):
			}
			if time.Until(until) > 4*time.Second {
				child, cancel := context.WithTimeout(ctx, 4*time.Second)
				ok := healthy(child)
				if t.tunMAC != "" {
					ok = ok && t.tunReady() && t.healthyTUN(&traffic) == nil && child.Err() == nil
				}
				cancel()
				if !ok {
					return ErrCheck
				}
			}
			select {
			case <-ctx.Done():
				return ErrCheck
			case <-time.After(time.Until(minTime(next, until))):
			}
			if !time.Now().Before(until) {
				break
			}
		}
		return nil
	})
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
