package keenetic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"time"
)

// Optional acceleration for exactly the IPv4 networks in the pinned ru.mrs.
// No user-supplied command lines, and never reuse an existing ipset.
const ruSet = "b2pk_direct_ru4"
const ruCreate = "ipset create " + ruSet + " hash:net family inet hashsize 16384 maxelem 20000"
const ruDigest = "728086157100e7a3c0a41f548d852a17fca1e8b5b6463154d95ea234eee25dca"
const previousRUDigest = "5de8c6a591c205b20c823d0447e630bfe8165591dedccb65536f4708664c5bfb"

var errIPList = errors.New("Не удалось загрузить проверенные диапазоны РФ. Сеть не переключалась.")

func directEntries(data []byte, dst io.Writer) error {
	for len(data) > 0 {
		line, rest, _ := bytes.Cut(data, []byte{'\n'})
		data = rest
		n, e := netip.ParsePrefix(string(line))
		if e != nil || n != n.Masked() {
			return errIPList
		}
		if !n.Addr().Is4() {
			continue
		}
		if n.Bits() < 8 || n.Addr().IsPrivate() || !n.Addr().IsGlobalUnicast() {
			return errIPList
		}
		if _, e := io.WriteString(dst, "add "+ruSet+" "+n.String()+"\n"); e != nil {
			return errIPList
		}
	}
	return nil
}

func restoreDirect(parent context.Context, path string) error {
	f, e := os.Open(path)
	if e != nil {
		return errIPList
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 1<<20))
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if e != nil || (digest != ruDigest && digest != previousRUDigest) {
		return errIPList
	}
	var input bytes.Buffer
	input.Grow(len(raw))
	if directEntries(raw, &input) != nil {
		return errIPList
	}
	return restoreSet(parent, &input)
}
func restoreSet(parent context.Context, input *bytes.Buffer) error {
	ctx, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/opt/sbin/ipset", "restore")
	cmd.Stdin = input
	if cmd.Run() != nil {
		return errIPList
	}
	return nil
}

const profileSet = "b2pk_profile_tcp"
const profileCreate = "ipset create " + profileSet + " hash:net family inet hashsize 16384 maxelem 20000"

func (t *Trial) ForSession(s any) *Trial {
	v, ok := s.(interface{ DirectTCP() []netip.Prefix })
	if !t.Profiles() || !ok {
		return t
	}
	copy := *t
	copy.directTCP = v.DirectTCP()
	return &copy
}
func (t *Trial) restoreProfile(ctx context.Context) error {
	var b bytes.Buffer
	for _, p := range t.directTCP {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() < 8 || p != p.Masked() {
			return errIPList
		}
		b.WriteString("add " + profileSet + " " + p.String() + "\n")
	}
	return restoreSet(ctx, &b)
}
