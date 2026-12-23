package probe

import (
	"context"
	"errors"
	"maps"
	"net"
	"os"
	"runtime"
	"sort"
	"time"

	"beam2pk/internal/subs"
)

const TUNName = "b2pktun0"

var ErrTUN = errors.New("Интерфейс TUN недоступен или занят. Проверьте /dev/net/tun и поддержку TUN в Xray.")

// StartTUN creates an unnumbered interface only. Routing belongs to the
// single-client trial adapter. The caller must stop the session on return.
func (r Runner) StartTUN(ctx context.Context, profile subs.Profile, nodes []subs.Node, port int, expires int64) (Session, Result, string, error) {
	if !r.Gateway || r.LocalOnly || !tunVacant() {
		return nil, Result{}, "", ErrTUN
	}
	r.phoneTUN = true
	return r.StartXray(ctx, profile, nodes, true, port, expires)
}

func tunVacant() bool {
	if runtime.GOOS != "linux" || os.Getenv("XRAY_TUN_FD") != "" {
		return false
	}
	info, e := os.Stat("/dev/net/tun")
	if e != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	_, e = os.Stat("/sys/class/net/" + TUNName)
	return os.IsNotExist(e)
}

func TUNUp() bool {
	nic, e := net.InterfaceByName(TUNName)
	return e == nil && nic.Flags&net.FlagUp != 0 && nic.Flags&net.FlagPointToPoint != 0 && nic.MTU == 1400
}

func waitTUN(ctx context.Context, s Session) bool {
	for i := 0; i < 30 && s.Alive(); i++ {
		if TUNUp() {
			// Keenetic rebuilds netfilter asynchronously on link creation.
			select {
			case <-ctx.Done():
				return false
			case <-time.After(2800 * time.Millisecond):
				return s.Alive() && TUNUp()
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
	return false
}

func tunInbound() object {
	return object{"protocol": "tun", "tag": "phone-tun",
		"settings": object{"name": TUNName, "mtu": 1400},
		"sniffing": object{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}}
}

// Only public port 53 packets reaching this TUN can use the profile's
// validated resolver list. No system resolver changes, listener or redirects.
func addPhoneDNS(cfg object) {
	if cfg["dns"] == nil {
		return
	}
	out := object{"protocol": "dns", "tag": "phone-dns", "settings": object{}}
	cfg["outbounds"] = append(cfg["outbounds"].([]object), out)
	route := cfg["routing"].(object)
	rule := object{"type": "field", "inboundTag": []string{"phone-tun"}, "network": "tcp,udp", "port": "53", "outboundTag": "phone-dns"}
	route["rules"] = append([]object{rule}, route["rules"].([]object)...)
}

// Freeze the main group for this trial, preserving independent provider rules.
func (p *nativePlan) pinGroup(i int) {
	if key := p.tcpGroup(); p.load[key] != nil && p.eligibleExit(key, i) {
		p.selectors = maps.Clone(p.selectors)
		p.selectors[key] = []int{i}
	}
}

// Admission requires two real replies. Rank by the worse sample to avoid
// choosing an unstable server based on a single fortunate measurement.
func confirmFinalists(ctx context.Context, results []Result, limit int, again func(int) Result) {
	var sorted []int
	for i, v := range results {
		if v.ViaRelay {
			results[i] = Result{Problem: Failed}
			continue
		}
		if v.Accessible() {
			sorted = append(sorted, i)
		}
	}
	sort.SliceStable(sorted, func(i, j int) bool { return results[sorted[i]].MS < results[sorted[j]].MS })
	n := min(len(sorted), 3)
	first := make([]Result, n)
	for k, i := range sorted {
		if k < n {
			first[k] = results[i]
		}
		results[i] = Result{Problem: Failed}
	}
	parallelLimit(ctx, n, max(1, min(limit, 2)), func(k int) {
		i := sorted[k]
		check := again(i)
		if ctx.Err() == nil && check.Accessible() && !check.ViaRelay {
			check.MS = max(check.MS, first[k].MS)
			check.Backup = check.Backup || first[k].Backup
			results[i] = check
		}
	})
}
