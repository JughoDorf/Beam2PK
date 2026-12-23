package keenetic

import (
	"golang.org/x/sys/unix"
	"syscall"
)

func bindHome(_, _ string, raw syscall.RawConn) error {
	var err error
	if e := raw.Control(func(fd uintptr) {
		err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, homeBridge)
	}); e != nil {
		return e
	}
	return err
}
