package keenetic

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

func shareLock(dir string) (func(), error) {
	f, e := os.Open(filepath.Join(dir, "share-wan"))
	if e != nil {
		return nil, ErrShare
	}
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil, ErrShare
	}
	return func() { f.Close() }, nil
}
