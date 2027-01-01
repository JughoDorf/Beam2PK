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

var ErrMemory = errors.New("Мало свободной памяти для безопасного запуска ядра VPN. Откройте диагностику и повторите позже.")

func kib(buf []byte, name string) (int, bool) {
	for len(buf) > 0 {
		line, tail, _ := bytes.Cut(buf, []byte{'\n'})
		buf = tail
		key, value, ok := bytes.Cut(line, []byte{':'})
		if !ok || string(key) != name {
			continue
		}
		// /proc uses ASCII whitespace. Avoid a slice of fields on each
		// request, especially on kernels that need the cache estimate.
		raw, unit := bytes.CutSuffix(bytes.TrimSpace(value), []byte("kB"))
		if !unit || len(raw) == 0 || (raw[len(raw)-1] != ' ' && raw[len(raw)-1] != '\t') {
			break
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' {
			break
		}
		if n, e := strconv.Atoi(string(raw)); e == nil {
			return n, true
		}
		break
	}
	return 0, false
}

func limits(buf []byte, cpus int) RouterLimits {
	total, _ := kib(buf, "MemTotal")
	available, known := kib(buf, "MemAvailable")
	if !known {
		// Older kernels have no MemAvailable. Do not count swap or shared pages.
		if free, ok := kib(buf, "MemFree"); ok {
			available, known = free, true
			cached, hasCache := kib(buf, "Cached")
			shared, hasShared := kib(buf, "Shmem")
			if hasCache && hasShared && cached > shared {
				available += (cached - shared) / 2
			}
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

// LaunchLimits takes a fresh snapshot at each admission decision. Panel
// RSS is diagnostic only and never influences the core or batch size.
func LaunchLimits() RouterLimits {
	b, _ := os.ReadFile("/proc/meminfo")
	return limits(b, runtime.NumCPU())
}

func Resources() RouterLimits {
	v := LaunchLimits()
	b, _ := os.ReadFile("/proc/self/status")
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
