//go:build !linux

package keenetic

func (t *Trial) AdminTUN(dir string) (*Trial, error) { return nil, ErrConflict }
