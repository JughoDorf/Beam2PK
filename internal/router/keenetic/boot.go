package keenetic

import (
	"encoding/hex"
	"net"
	"os"
	"strings"
)

// BootIdentity distinguishes router boots from ordinary service restarts.
// Bind the saved policy to this bridge even when a USB drive is moved.
func (t *Trial) BootIdentity() (id, bridge string, err error) {
	if t == nil || t.localOnly || !t.profiles {
		return "", "", ErrConflict
	}
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", "", ErrConflict
	}
	id = strings.TrimSpace(string(b))
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return "", "", ErrConflict
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err != nil || len(raw) != 16 || id == "00000000-0000-0000-0000-000000000000" {
		return "", "", ErrConflict
	}
	h, err := HomeIPv4()
	if err != nil || h.Masked().String() != t.scope {
		return "", "", ErrConflict
	}
	iface, err := net.InterfaceByName(homeBridge)
	if err != nil || !validMAC(iface.HardwareAddr.String()) {
		return "", "", ErrConflict
	}
	return id, h.String() + "/" + iface.HardwareAddr.String(), nil
}
