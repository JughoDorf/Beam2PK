package keenetic

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	"beam2pk/internal/probe"
)

type Snapshot struct {
	CPU      float64
	Source   string
	Down, Up int64
}

// WAN accounting uses only two in-memory baselines. No cron entry, writes
// or interpolation across midnight. The caller serializes explicit reads.
type Usage struct {
	iface string
	last  counts
	day   counts
	month counts
}

type Volume struct {
	Since int64  `json:"since"`
	Bytes uint64 `json:"bytes"`
}

func (u *Usage) Read() (day, month *Volume) {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, nil
	}
	iface := wanName(string(raw))
	if iface == "" {
		return nil, nil
	}
	dev, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, nil
	}
	cur := parseCounts("", string(dev), iface)
	if !cur.link {
		return nil, nil
	}
	cur.at = time.Now()
	if u.iface != iface || cur.rx < u.last.rx || cur.tx < u.last.tx || cur.at.Unix() < u.last.at.Unix() {
		u.iface, u.day, u.month = iface, cur, cur
	}
	u.last = cur
	forPeriod := func(base *counts, daily bool) *Volume {
		if base.at.Year() != cur.at.Year() || base.at.Month() != cur.at.Month() || daily && base.at.Day() != cur.at.Day() {
			*base = cur
		}
		if cur.at.Unix() <= base.at.Unix() {
			return nil
		}
		return &Volume{Since: base.at.Unix(), Bytes: (cur.rx - base.rx) + (cur.tx - base.tx)}
	}
	return forPeriod(&u.day, true), forPeriod(&u.month, false)
}
type counts struct {
	at                  time.Time
	total, idle, rx, tx uint64
	link                bool
}

func wanName(raw string) string {
	name := ""
	best := int64(1 << 32)
	for line := range strings.Lines(raw) {
		var f [8]string
		n := 0
		for field := range strings.FieldsSeq(line) {
			f[n] = field
			n++
			if n == len(f) {
				break
			}
		}
		if n < len(f) || f[1] != "00000000" || f[7] != "00000000" || f[0] == "lo" || strings.HasPrefix(f[0], "br") || f[0] == probe.TUNName {
			continue
		}
		cost, e := strconv.ParseInt(f[6], 10, 64)
		if e == nil && cost >= 0 && cost < best {
			best = cost
			name = f[0]
		}
	}
	return name
}
func parseCounts(stat, dev, iface string) counts {
	var r counts
	first, _, _ := strings.Cut(stat, "\n")
	f := strings.Fields(first)
	if len(f) >= 9 && f[0] == "cpu" {
		for i, s := range f[1:9] {
			n, e := strconv.ParseUint(s, 10, 64)
			if e != nil {
				return counts{}
			}
			r.total += n
			if i == 3 || i == 4 {
				r.idle += n
			}
		}
	}
	for line := range strings.Lines(dev) {
		name, data, ok := strings.Cut(line, ":")
		if !ok || iface == "" || strings.TrimSpace(name) != iface {
			continue
		}
		items := strings.Fields(data)
		if len(items) < 9 {
			break
		}
		rx, er := strconv.ParseUint(items[0], 10, 64)
		tx, et := strconv.ParseUint(items[8], 10, 64)
		if er == nil && et == nil {
			r.rx, r.tx, r.link = rx, tx, true
		}
		break
	}
	return r
}
func readCounts(iface string) counts {
	cpu, _ := os.ReadFile("/proc/stat")
	dev, _ := os.ReadFile("/proc/net/dev")
	r := parseCounts(string(cpu), string(dev), iface)
	r.at = time.Now()
	return r
}
func interval(first, last counts, source string) Snapshot {
	s := Snapshot{CPU: -1}
	if last.total > first.total && first.total > 0 && last.idle >= first.idle && last.idle-first.idle <= last.total-first.total {
		s.CPU = 100 * (1 - float64(last.idle-first.idle)/float64(last.total-first.total))
	}
	dt := last.at.Sub(first.at).Seconds()
	if dt > 0 && first.link && last.link && last.rx >= first.rx && last.tx >= first.tx {
		s.Source = source
		s.Down = int64(float64(last.rx-first.rx) * 8 / dt)
		s.Up = int64(float64(last.tx-first.tx) * 8 / dt)
	}
	return s
}

// Two reads per explicit request. No listener or polling task remains.
func Sample(ctx context.Context, tun bool) Snapshot {
	iface, source := probe.TUNName, "TUN"
	if !tun {
		raw, _ := os.ReadFile("/proc/net/route")
		iface, source = wanName(string(raw)), "WAN"
	}
	first := readCounts(iface)
	select {
	case <-ctx.Done():
		return Snapshot{CPU: -1}
	case <-time.After(650 * time.Millisecond):
	}
	return interval(first, readCounts(iface), source)
}
