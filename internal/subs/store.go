package subs

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"go.yaml.in/yaml/v3"
	"os"
	"path/filepath"
	"slices"
)

type Library struct {
	Active   string
	Revision string
	Items    []Subscription
}

func (l *Library) Current() *Subscription {
	for i := range l.Items {
		if l.Items[i].ID == l.Active {
			return &l.Items[i]
		}
	}
	return nil
}
func Open(dir string) (Library, error) {
	var l Library
	if err := os.MkdirAll(dir, 0700); err != nil {
		return l, err
	}
	f, err := os.Open(filepath.Join(dir, "subs.json"))
	if errors.Is(err, os.ErrNotExist) {
		l = Library{Revision: ID(), Items: []Subscription{}}
		return l, l.Save(dir)
	}
	if err != nil {
		return l, err
	}
	err = json.NewDecoder(f).Decode(&l)
	f.Close()
	if err != nil {
		return l, err
	}
	if len(l.Items) > 0 && l.Current() == nil {
		return l, errors.New("invalid selection")
	}
	// Retire only the built-in entries from versions prior to 0.5.
	previous := len(l.Items)
	l.Items = slices.DeleteFunc(l.Items, func(s Subscription) bool { return s.Kind == "demo" })
	if previous != len(l.Items) {
		if l.Current() == nil {
			l.Active = ""
			if len(l.Items) > 0 {
				l.Active = l.Items[0].ID
			}
		}
		l.Revision = ID()
		return l, l.Save(dir)
	}
	return l, nil
}
func (l Library) Save(dir string) error {
	return atomicWrite(dir, "subs.json", func(f *os.File) error { return json.NewEncoder(f).Encode(l) })
}

// Stage a new generation before committing its reference in subs.json.
func (s *Subscription) Stage(dir string) error {
	if s.Kind == "demo" || len(s.Nodes) == 0 {
		return ErrFormat
	}
	s.Provider = ID()
	dst := filepath.Join(dir, s.Provider)
	if e := os.Mkdir(dst, 0700); e != nil {
		return e
	}
	err := atomicWrite(dst, "sub_main.yaml", func(f *os.File) error {
		enc := yaml.NewEncoder(f)
		enc.SetIndent(2)
		if e := enc.Encode(map[string][]Node{"proxies": s.Nodes}); e != nil {
			return e
		}
		return enc.Close()
	})
	if err != nil {
		RemoveProvider(dir, s.Provider)
	} else {
		// Profile summaries live in subs.json. Keep connection parameters only in YAML.
		s.Nodes = nil
		for i := range s.Profiles {
			s.Profiles[i].XrayJSON = nil
		}
	}
	return err
}
func RemoveProvider(dir, id string) error {
	if id == "" {
		return nil
	}
	if _, e := hex.DecodeString(id); len(id) != 24 || e != nil {
		return errors.New("invalid provider id")
	}
	dst := filepath.Join(dir, id)
	if e := os.Remove(filepath.Join(dst, "sub_main.yaml")); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	os.Remove(dst)
	return nil
}
func atomicWrite(dir, name string, write func(*os.File) error) error {
	f, err := os.CreateTemp(dir, ".subs-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
