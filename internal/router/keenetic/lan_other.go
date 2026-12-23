//go:build !linux

package keenetic

import "syscall"

func bindHome(_, _ string, _ syscall.RawConn) error { return ErrConflict }
