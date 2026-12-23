// Package keenetic owns only ephemeral Beam2PK trial resources. Never flush
// system chains, persist a hook or touch the existing XKeen service.
package keenetic

import (
	"context"
	"errors"
	"fmt"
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
var ErrCleanup = errors.New("Проверьте очистку временных правил. Перехват ограничен таймером ipset.")
var ErrCheck = errors.New("Проверка соединения прервана. Тест остановлен.")

// UseProfiles disables all kernel-level country exclusions. LAN exclusions remain.
func (t *Trial) UseProfiles()   { t.profiles = true; t.ruFile = "" }
func (t *Trial) Profiles() bool { return t != nil && t.profiles }

type Trial struct {
	sharing    bool
	policy     *networkPolicy
	client     netip.Addr
	tunMAC     string
	profiles   bool
	directTCP  []netip.Prefix
	localOnly  bool
	scope      string
	ruFile     string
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
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil, ErrConflict
	}
	scope, e := home()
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
	var scope string
	for _, a := range list {
		p, e := netip.ParsePrefix(a.String())
		if e != nil || p.Addr().IsLinkLocalUnicast() {
			continue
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
	argv := strings.Fields(line)
	switch argv[0] {
	case "ip", "ipset", "iptables":
	default:
		return "", ErrConflict
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/opt/sbin/"+argv[0], argv[1:]...).Output()
	// Old Entware iptables fails immediately when the firmware is updating
	// the firewall. Only this error guarantees the operation never ran.
	// Keep both calls inside the original deadline, including the lock wait.
	var exit *exec.ExitError
	if argv[0] == "iptables" && errors.As(err, &exit) && strings.Contains(string(exit.Stderr), "xtables lock") && ctx.Err() == nil {
		b, err = exec.CommandContext(ctx, "/opt/sbin/iptables", append([]string{"-w"}, argv[1:]...)...).Output()
	}
	if err != nil {
		return "", fmt.Errorf("Не выполнена проверка или операция %s %s.", argv[0], argv[1])
	}
	return strings.TrimSpace(string(b)), nil
}

// Refuse to coexist with production interception. Check at the time of use.
func (t *Trial) Available() error { return t.available(false) }

// Before starting a second process even loopback-only measurements must
// reject existing proxy cores. During Run our own b2core is expected.
func (t *Trial) BeforeStart() error { return t.available(true) }
func (t *Trial) available(starting bool) error {
	if _, e := os.Stat("/tmp/.xkeen/ready"); !os.IsNotExist(e) {
		return ErrConflict
	}
	// Process order is irrelevant. Avoid sorting and allocating DirEntry
	// objects and a fresh ReadFile buffer per PID on every lease renewal.
	proc, e := os.Open("/proc")
	if e != nil {
		return ErrConflict
	}
	entries, e := proc.Readdirnames(-1)
	proc.Close()
	if e != nil {
		return ErrConflict
	}
	var comm [64]byte
	for _, name := range entries {
		if name[0] < '0' || name[0] > '9' {
			continue
		}
		f, err := os.Open("/proc/" + name + "/comm")
		if err != nil {
			continue
		} // A short-lived process may have exited.
		n, _ := f.Read(comm[:])
		f.Close()
		switch strings.TrimSpace(string(comm[:n])) {
		case "b2core", "b2xcore":
			if starting {
				return ErrConflict
			}
		case "mihomo", "xray", "sing-box":
			return ErrConflict
		}
	}
	if t.localOnly {
		return nil
	}
	scope, e := home()
	if e != nil || scope != t.scope {
		return ErrConflict
	}
	return nil
}

type stage struct{ add, undo string }

var bypassDestinations = [...]string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"}

func (t *Trial) plan() []stage {
	var ops []stage
	add := func(create, remove string) { ops = append(ops, stage{create, remove}) }
	for _, name := range []string{gate, lease} {
		add("ipset create "+name+gateSpec, "ipset destroy "+name)
	}
	if t.ruFile != "" {
		add(ruCreate, "ipset destroy "+ruSet)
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
	if t.ruFile != "" {
		appendRule("-m set --match-set " + ruSet + " dst -j RETURN")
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
	t.addIngress(add, false)
	return ops
}

func (t *Trial) conflicts() error {
	return t.checkRules(false)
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
	if t.localOnly || t.tunMAC != "" && !t.validTUNScope() || t.policy != nil && !t.validNetwork() || retain != nil && t.client.IsValid() && t.policy == nil && !t.validTUNScope() {
		return ErrConflict
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = t.checkRules(!dry); err != nil {
		return err
	}
	var undo []string
	defer func() {
		if retain != nil && *retain && err == nil {
			return
		}
		failed := false
		for i := len(undo) - 1; i >= 0; i-- {
			if t.undo(undo[i]) != nil {
				failed = true
			}
		}
		if failed && (dry || t.checkRules(true) != nil) {
			err = ErrCleanup
		}
	}()
	for _, op := range t.plan() {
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
		if _, e := t.run(op.add); e != nil {
			return e
		}
		undo = append(undo, op.undo)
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
	raw, e := t.run("iptables -t mangle -nvx -L " + chain)
	if e != nil {
		return 0, 0, false
	}
	var tcp, udp uint64
	var seen int
	target := "TPROXY"
	if t.isTUN() {
		target = "MARK"
	}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != target {
			continue
		}
		n, e := strconv.ParseUint(f[0], 10, 64)
		if e != nil {
			return 0, 0, false
		}
		switch f[3] {
		case "tcp":
			tcp = n
			seen |= 1
		case "udp":
			udp = n
			seen |= 2
		}
	}
	return tcp, udp, seen == 3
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
