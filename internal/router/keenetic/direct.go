package keenetic

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/routing"
)

// Optional acceleration for exactly the IPv4 networks in the pinned ru.mrs.
// No user-supplied command lines, and never reuse an existing ipset.
const ruSet = "b2pk_direct_ru4"
const ruCreate = "ipset create " + ruSet + " hash:net family inet hashsize 16384 maxelem 20000"
const ruDestroy = "ipset destroy " + ruSet
const ruReturn = "-m set --match-set " + ruSet + " dst -j RETURN"

// TUN may share the same chain with a WireGuard ingress. Use the same
// home-bridge selector as the overlay exceptions. Only packets already
// admitted by the scoped ingress can match this RETURN before MARK.
// TODO(verify-on-router): confirm the combined selector's saved form.
func (t *Trial) regionRule() string {
	if t.isTUN() {
		return "-i br0 " + ruReturn
	}
	return ruReturn
}

// Keep part of the caller's deadline for teardown and the mandatory path.
// The optional restore also has its own six-second limit.
const regionReserve = 3 * time.Second

var errIPList = errors.New("Не удалось загрузить проверенные диапазоны РФ. Сеть не переключалась.")

func directEntries(data string, dst io.Writer) error {
	w := bufio.NewWriterSize(dst, 16<<10)
	entries := 0
	for len(data) > 0 {
		line, rest, _ := strings.Cut(data, "\n")
		data = rest
		n, e := netip.ParsePrefix(line)
		if e != nil || n != n.Masked() {
			return errIPList
		}
		if !n.Addr().Is4() {
			continue
		}
		if n.Bits() < 8 || n.Addr().IsPrivate() || !n.Addr().IsGlobalUnicast() {
			return errIPList
		}
		if err := writePrefix(w, ruSet, n); err != nil {
			return errIPList
		}
		entries++
	}
	if entries == 0 {
		return errIPList
	}
	return w.Flush()
}

func writePrefix(w *bufio.Writer, set string, p netip.Prefix) error {
	if w.Available() < 64 {
		if err := w.Flush(); err != nil {
			return err
		}
	}
	b := append(w.AvailableBuffer(), "add "...)
	b = append(b, set...)
	b = append(b, ' ')
	b = p.AppendTo(b)
	_, err := w.Write(append(b, '\n'))
	return err
}

func restoreDirect(parent context.Context, path string) error {
	raw, _, e := routing.ReadPinnedRanges(path)
	if e != nil {
		return errIPList
	}
	return restoreSet(parent, func(w io.Writer) error { return directEntries(raw, w) })
}

// The set is newly created and still detached. Stream to one restore process
// instead of building another half-megabyte copy of the complete command list.
func restoreSet(parent context.Context, write func(io.Writer) error) error {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/opt/sbin/ipset", "restore")
	input, err := cmd.StdinPipe()
	if err != nil {
		return errIPList
	}
	if err := cmd.Start(); err != nil {
		input.Close()
		return errIPList
	}
	writeErr := write(input)
	closeErr := input.Close()
	if err := cmd.Wait(); err != nil || writeErr != nil || closeErr != nil || ctx.Err() != nil {
		return errIPList
	}
	return nil
}

const profileSet = "b2pk_profile_tcp"
const profileCreate = "ipset create " + profileSet + " hash:net family inet hashsize 16384 maxelem 20000"

func (t *Trial) ForSession(s any) *Trial {
	if t != nil && t.policy != nil {
		// A replacement process must authorize its own list, even if a
		// caller starts from a previously bound copy of the same scope.
		if t.ruFile != "" {
			t = t.withoutRegion()
		}
		if t.policy.mode != "tproxy" && t.policy.mode != "tun" {
			return t
		}
		v, ok := s.(interface{ DirectRegion() routing.RegionSource })
		if !ok {
			return t
		}
		src := v.DirectRegion()
		if src.Path() == "" || src.IsTUN() != t.isTUN() {
			return t
		}
		return t.withRegion(src, probe.LaunchLimits())
	}
	v, ok := s.(interface{ DirectTCP() []netip.Prefix })
	if !t.Profiles() || !ok {
		return t
	}
	copy := *t
	copy.directTCP = v.DirectTCP()
	return &copy
}

func (t *Trial) withoutRegion() *Trial {
	if t.regionBase != nil {
		return t.regionBase
	}
	one := *t
	one.ruFile, one.loadDirect = "", nil
	return &one
}

// A firewall rebuild may attach or omit the optional set. Only copies
// descended from this very same frozen capture can share TUN history.
func (t *Trial) captureOwner() *Trial {
	if t != nil && t.regionBase != nil {
		return t.regionBase
	}
	return t
}

// A region set is only an optimization. Keep the existing memory reserve for
// the core and OS, including on old kernels without a reliable memory reading.
func (t *Trial) withRegion(src routing.RegionSource, mem probe.RouterLimits) *Trial {
	if !t.validNetwork() || t.ruFile != "" || src.IsTUN() != t.isTUN() || src.Path() == "" ||
		!mem.Known || mem.Low || mem.Available < 32*1024 {
		return t
	}
	// A minimal Mihomo install may only have MRS files. Do not create and
	// roll back firewall objects for a missing or unsuitable optional file.
	// This is only an admission check. Text still verifies the actual bytes.
	info, err := os.Lstat(src.Path())
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1<<20 {
		return t
	}
	one := *t
	one.regionBase = t
	one.ruFile = src.Path()
	// A managed loader owns the whole detached create+restore step.
	// Validate the exact input before reserving kernel memory. Neither
	// the bytes nor the restore writer survive this call.
	one.loadDirect = func(ctx context.Context, _ string) error {
		if deadline, ok := ctx.Deadline(); ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, deadline.Add(-regionReserve))
			defer cancel()
		}
		if ctx.Err() != nil {
			return errIPList
		}
		raw, err := src.Text()
		if err != nil || ctx.Err() != nil {
			return errIPList
		}
		if _, err := t.run(ruCreate); err != nil {
			return errIPList
		}
		if err := restoreSet(ctx, func(w io.Writer) error { return directEntries(raw, w) }); err != nil {
			// A partial restore is never attached. Only destroy a set
			// whose creation succeeded in this invocation.
			if t.undo(ruDestroy) != nil {
				return ErrCleanup
			}
			return errIPList
		}
		return nil
	}
	return &one
}

func (t *Trial) restoreProfile(ctx context.Context) error {
	return restoreSet(ctx, func(dst io.Writer) error {
		w := bufio.NewWriterSize(dst, 16<<10)
		for _, p := range t.directTCP {
			if !p.IsValid() || !p.Addr().Is4() || p.Bits() < 8 || p != p.Masked() {
				return errIPList
			}
			if err := writePrefix(w, profileSet, p); err != nil {
				return errIPList
			}
		}
		return w.Flush()
	})
}
