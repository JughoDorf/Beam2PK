package keenetic

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"strings"
)

// Read a bounded prefix once after a real repair. Conntrack does not carry
// the provider's domain decision or proof of ownership. No global flush,
// no deletion by IP, and no tuple is returned to the user or recorded.
func (f *Forward) UnansweredVideo(ctx context.Context) (int, bool) {
	if f == nil || !f.Valid() || f.t == nil || !f.t.validNetwork() || f.t.policy.scope != "home" || ctx.Err() != nil {
		return 0, false
	}
	subnet, e := netip.ParsePrefix(f.t.scope)
	if e != nil {
		return 0, false
	}
	file, e := os.Open("/proc/net/nf_conntrack")
	if e != nil {
		return 0, false
	}
	defer file.Close()
	scan := bufio.NewScanner(io.LimitReader(file, 512<<10))
	scan.Buffer(make([]byte, 4096), 4096)
	count := 0
	for scan.Scan() {
		if ctx.Err() != nil {
			return count, false
		}
		line := scan.Bytes()
		if !bytes.Contains(line, []byte("[UNREPLIED]")) || !bytes.Contains(line, []byte("dport=443 ")) {
			continue
		}
		parts := strings.Fields(string(line))
		// Keenetic can insert packet and byte counters before UNREPLIED.
		// Only the ORIGINAL tuple decides which UDP service is counted.
		if len(parts) < 10 || parts[0] != "ipv4" || parts[2] != "udp" || parts[8] != "dport=443" {
			continue
		}
		src, _ := netip.ParseAddr(strings.TrimPrefix(parts[5], "src="))
		dst, _ := netip.ParseAddr(strings.TrimPrefix(parts[6], "dst="))
		if subnet.Contains(src) && dst.Is4() && dst.IsGlobalUnicast() && !dst.IsPrivate() {
			count++
		}
	}
	return count, scan.Err() == nil
}
