package keenetic

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"beam2pk/internal/wg"
)

var (
	errNoWAN      = errors.New("Не удалось подтвердить внешний IPv4-интерфейс. Проверьте основной выход в интернет. Раздача ожидает обновления сетевых правил.")
	errMultiWAN   = errors.New("У нескольких выходов одинаковый приоритет. Задайте один основной интернет-канал в KeeneticOS.")
	errOtherWAN   = errors.New("Основной маршрут ведёт в локальную сеть, туннель или не совпадает с маршрутом системы. Проверьте приоритеты подключений.")
	errChangedWAN = errors.New("Выход в интернет изменился. Правила раздачи пока не подтверждены. Обновите статус после восстановления WAN.")
)

type shareUplink struct {
	name, public string
}

// Even with a valid kernel route, never interpolate wildcards, device aliases,
// option names or paths in an iptables argument. Linux IFNAMSIZ includes NUL.
func safeWANName(name string) bool {
	if len(name) == 0 || len(name) > 15 || !letterWAN(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !letterWAN(c) && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	lower := strings.ToLower(name)
	for _, prefix := range []string{"lo", "br", "lan", "virbr", "veth", "wg", "nwg", "bmwg", "b2", "opkgtun", "tun", "tap", "tailscale", "zt", "gre", "ipip", "sit", "ifb", "dummy", "vxlan", "docker"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	return true
}

func letterWAN(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Use only an unambiguous best running default in the main IPv4 table.
// Rank before filtering: if a VPN wins, do not quietly open a backup WAN.
// Unlike traffic accounting, an incomplete snapshot is never sufficient.
func shareDefault(r io.Reader) (string, error) {
	in := &io.LimitedReader{R: r, N: 256 << 10}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 512), 1024)
	var winner string
	var best uint64
	var tie, rejected bool
	for sc.Scan() {
		var f [8]string
		n := 0
		for field := range strings.FieldsSeq(sc.Text()) {
			f[n] = field
			n++
			if n == len(f) {
				break
			}
		}
		if n == 0 || n >= 2 && f[0] == "Iface" && f[1] == "Destination" {
			continue
		}
		if n != len(f) {
			return "", errNoWAN
		}
		if f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, e1 := strconv.ParseUint(f[3], 16, 32)
		metric, e2 := strconv.ParseUint(f[6], 10, 32)
		if e1 != nil || e2 != nil {
			return "", errNoWAN
		}
		if flags&1 == 0 { // RTF_UP
			continue
		}
		if winner == "" || metric < best {
			winner, best, tie, rejected = f[0], metric, false, flags&0x200 != 0
		} else if metric == best {
			tie = tie || f[0] != winner
			rejected = rejected || flags&0x200 != 0
		}
	}
	switch {
	case sc.Err() != nil || in.N <= 0 || winner == "" || rejected:
		return "", errNoWAN
	case tie:
		return "", errMultiWAN
	case !safeWANName(winner):
		return "", errOtherWAN
	}
	return winner, nil
}

// Only Ethernet-like uplinks (including VLAN and mobile adapters) and PPP.
// Do not open a bridge, slave, TAP or WireGuard device even if renamed.
func shareLinkType(root, name string) bool {
	if !safeWANName(name) {
		return false
	}
	path := filepath.Join(root, name)
	kind, e := os.ReadFile(filepath.Join(path, "type"))
	if e != nil {
		return false
	}
	switch strings.TrimSpace(string(kind)) {
	case "1", "512": // ARPHRD_ETHER, ARPHRD_PPP
	default:
		return false
	}
	for _, entry := range []string{"master", "bridge", "brport", "tun_flags"} {
		if _, e := os.Lstat(filepath.Join(path, entry)); !os.IsNotExist(e) {
			return false
		}
	}
	return true
}

func lookupAgrees(raw, name string) bool {
	line, _, _ := strings.Cut(strings.TrimSpace(raw), "\n")
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "192.0.2.8" {
		return false
	}
	found := false
	for i, f := range fields {
		if f == "dev" {
			if found || i+1 >= len(fields) || fields[i+1] != name {
				return false
			}
			found = true
		}
	}
	return found
}

func detectShareWAN(run func(string) (string, error)) (shareUplink, error) {
	f, e := os.Open("/proc/net/route")
	if e != nil {
		return shareUplink{}, errNoWAN
	}
	name, e := shareDefault(f)
	f.Close()
	if e != nil {
		return shareUplink{}, e
	}
	if !shareLinkType("/sys/class/net", name) {
		return shareUplink{}, errOtherWAN
	}
	n, e := net.InterfaceByName(name)
	if e != nil || n.Flags&net.FlagUp == 0 || n.Flags&net.FlagLoopback != 0 {
		return shareUplink{}, errNoWAN
	}
	addrs, e := n.Addrs()
	if e != nil {
		return shareUplink{}, errNoWAN
	}
	u, e := uplinkAddresses(name, addrs)
	if e != nil {
		return shareUplink{}, e
	}
	// TODO(verify-on-router): confirm policy-routing output across firmware
	// versions. Kernel FIB lookup only; it does not send a packet or use DNS.
	raw, e := run("ip -4 route get 192.0.2.8")
	if e != nil || !lookupAgrees(raw, name) {
		return shareUplink{}, errOtherWAN
	}
	return u, nil
}

func uplinkAddresses(name string, addrs []net.Addr) (shareUplink, error) {
	var seen int
	var u shareUplink
	for _, v := range addrs {
		p, e := netip.ParsePrefix(v.String())
		if e != nil || !p.Addr().Is4() || !p.Addr().IsGlobalUnicast() {
			continue
		}
		seen++
		u.name = name
		if seen == 1 && wg.ValidEndpoint(p.Addr().String()) {
			u.public = p.Addr().String()
		} else {
			u.public = ""
		}
	}
	if seen == 0 {
		return shareUplink{}, errNoWAN
	}
	return u, nil
}
