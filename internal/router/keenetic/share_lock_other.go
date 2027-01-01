//go:build !linux

package keenetic

func shareLock(string) (func(), error)  { return nil, ErrShare }
func shareRuntimeFile() (string, error) { return "", ErrShare }
