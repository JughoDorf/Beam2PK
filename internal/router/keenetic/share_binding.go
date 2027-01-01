package keenetic

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

// A volatile reconciliation record survives panel and hook process restarts.
// It is only a cleanup hint. Selection always comes from the live routes.
func readShareLine(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", ErrShare
	}
	defer f.Close()
	var line [17]byte
	n, e := io.ReadFull(f, line[:])
	if e != io.ErrUnexpectedEOF || n < 2 || line[n-1] != '\n' {
		return "", ErrShare
	}
	return string(line[:n-1]), nil
}

func (s *Sharing) lastWAN() (string, error) {
	if _, e := os.Lstat(s.binding); os.IsNotExist(e) {
		return "", os.ErrNotExist
	}
	if !sharePermission(s.binding) {
		return "", ErrShare
	}
	v, e := readShareLine(s.binding)
	if e != nil {
		return "", ErrShare
	}
	if v == "-" {
		return "", nil
	}
	if !safeWANName(v) {
		return "", ErrShare
	}
	return v, nil
}

func (s *Sharing) rememberWAN(name string) error {
	if name == "" {
		name = "-"
	} else if !safeWANName(name) {
		return ErrShare
	}
	f, e := os.CreateTemp(filepath.Dir(s.binding), ".wan-*")
	if e != nil {
		return ErrShare
	}
	defer os.Remove(f.Name())
	_, e = io.WriteString(f, name+"\n")
	if f.Close() != nil || e != nil || os.Rename(f.Name(), s.binding) != nil {
		return ErrShare
	}
	return nil
}

func (s *Sharing) currentWAN() (shareUplink, error) {
	u, e := s.discover()
	if e != nil {
		return shareUplink{}, e
	}
	name, e := s.lastWAN()
	if e != nil || name == "" || u.name != name {
		return shareUplink{}, errChangedWAN
	}
	return u, nil
}

// Only an already owned interface with the legacy opt-in can claim the old
// ppp0 rules during upgrade. No fallback to that name when choosing a WAN.
func (s *Sharing) previousWAN() (string, error) {
	w, e := s.lastWAN()
	if !os.IsNotExist(e) {
		return w, e
	}
	if s.legacy {
		for _, op := range sharePolicy(legacyShareWAN, s.Guarded()) {
			if strings.Contains(op.add, " -i "+shareDev+" -j DROP") && s.hasRule(op) {
				return legacyShareWAN, nil
			}
		}
	}
	return "", nil
}
