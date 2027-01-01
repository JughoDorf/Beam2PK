package subs

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
	// Validate the whole document before migrating anything. Close the file
	// before a possible atomic replacement, including on Windows.
	d := json.NewDecoder(f)
	var catalog *Library
	err = d.Decode(&catalog)
	complete := err == nil && catalog != nil && d.Decode(&struct{}{}) == io.EOF
	f.Close()
	if err != nil {
		return l, err
	}
	if !complete {
		return l, errors.New("invalid subscription catalog")
	}
	l = *catalog
	if l.Active != "" && l.Current() == nil {
		return l, errors.New("invalid selection")
	}
	// Retire only the built-in entries from versions prior to 0.5.
	previous := len(l.Items)
	l.Items = slices.DeleteFunc(l.Items, func(s Subscription) bool { return s.Kind == "demo" })
	if previous != len(l.Items) {
		if l.Current() == nil {
			l.Active = ""
		}
		l.Revision = ID()
		return l, l.Save(dir)
	}
	return l, nil
}
func (l Library) Save(dir string) error {
	return atomicWrite(dir, "subs.json", func(f *os.File) error { return json.NewEncoder(f).Encode(l) })
}

// Profiles and provider records are separate files. A syntactically complete
// provider can still belong to a smaller generation. Check all indices before
// any profile is rebound. Multiple aliases may reference the same record.
func (s *Subscription) membersPresent(count int) bool {
	for _, profile := range s.Profiles {
		if len(profile.Members) == 0 {
			return false
		}
		for _, index := range profile.Members {
			if index < 0 || index >= count {
				return false
			}
		}
	}
	return true
}

// Stage a new generation before committing its reference in subs.json.
func (s *Subscription) Stage(dir string) error {
	if s.Kind == "demo" || len(s.Nodes) == 0 || len(s.Nodes) > 1000 || !s.membersPresent(len(s.Nodes)) {
		return ErrFormat
	}
	next := ID()
	dst := filepath.Join(dir, next)
	if e := os.Mkdir(dst, 0700); e != nil {
		return e
	}
	err := atomicWrite(dst, "sub_main.yaml", func(f *os.File) error {
		// JSON flow style is also YAML. Write one node at a time to keep
		// both the encoder buffer and the next read bounded by record size.
		w := bufio.NewWriter(f)
		enc := json.NewEncoder(w)
		w.WriteString(providerPrefix)
		for i := range s.Nodes {
			if i != 0 {
				w.WriteByte(',')
			}
			if err := enc.Encode(recordFor(&s.Nodes[i])); err != nil {
				return err
			}
		}
		w.WriteString("]}\n")
		return w.Flush()
	})
	if err != nil {
		RemoveProvider(dir, next)
	} else {
		// Profile summaries live in subs.json. Keep connection parameters only in YAML.
		s.Provider = next
		s.Nodes = nil
		for i := range s.Profiles {
			s.Profiles[i].XrayJSON = nil
		}
	}
	return err
}

const providerPrefix = "{\"proxies\":[\n"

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
