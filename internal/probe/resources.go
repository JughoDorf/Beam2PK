package probe

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"strconv"
)

// RouterLimits is a snapshot, taken only on diagnostics or before a core launch.
// All memory sizes are in KiB. GOMEMLIMIT is a Go GC target, not a hard cap.
type RouterLimits struct {
	Total, Available, PanelRSS     int
	Workers, Batch, Procs, HeapMiB int
	Known, Low                     bool
}

var ErrMemory = errors.New("Мало свободной памяти для безопасного запуска Mihomo. Откройте диагностику и повторите позже.")

func kib(buf []byte, name string) (int, bool) {
	for len(buf) > 0 {
		line, tail, _ := bytes.Cut(buf, []byte{'\n'})
		buf = tail
		key, value, ok := bytes.Cut(line, []byte{':'})
		if !ok || string(key) != name {
			continue
		}
		parts := bytes.Fields(value)
		if len(parts) != 2 || string(parts[1]) != "kB" {
			break
		}
		n, e := strconv.Atoi(string(parts[0]))
		return n, e == nil && n >= 0
	}
	return 0, false
}

func limits(buf []byte, cpus int) RouterLimits {
	total, _ := kib(buf, "MemTotal")
	available, known := kib(buf, "MemAvailable")
	if !known {
		// Older kernels have no MemAvailable. Do not count swap or shared pages.
		if free, ok := kib(buf, "MemFree"); ok {
			cached, _ := kib(buf, "Cached")
			shared, _ := kib(buf, "Shmem")
			available, known = free+max(0, cached-shared)/2, true
		}
	}
	v := RouterLimits{Total: total, Available: available, Known: known, Workers: 2, Batch: 16, Procs: 2, HeapMiB: 48}
	if total <= 256*1024 || !known || available < 96*1024 || cpus < 2 {
		v.Workers, v.Batch, v.Procs = 1, 8, 1
		if total <= 160*1024 || !known || available < 80*1024 {
			v.HeapMiB = 32
		}
	}
	if total >= 384*1024 && available >= 128*1024 && cpus >= 2 {
		v.Workers = 4
		v.Batch = 32
	}
	v.Low = known && available < (v.HeapMiB+16)*1024
	return v
}
func Resources() RouterLimits {
	b, _ := os.ReadFile("/proc/meminfo")
	v := limits(b, runtime.NumCPU())
	b, _ = os.ReadFile("/proc/self/status")
	v.PanelRSS, _ = kib(b, "VmRSS")
	return v
}

// Read only our child, never search by an executable name.
func (s *localSession) RSSKiB() int {
	if !s.Alive() || s.pid <= 0 {
		return 0
	}
	buf, _ := os.ReadFile("/proc/" + strconv.Itoa(s.pid) + "/status")
	v, _ := kib(buf, "VmRSS")
	if !s.Alive() {
		return 0
	}
	return v
}
