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

// One kernel b2wg0 per router. No runtime state on the Entware flash.
func shareRuntimeFile() (string, error) {
	const dir = "/tmp/.beam2pk-wireguard"
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return "", ErrShare
	}
	var st unix.Stat_t
	if unix.Lstat(dir, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0077 != 0 {
		return "", ErrShare
	}
	return filepath.Join(dir, "wan"), nil
}
