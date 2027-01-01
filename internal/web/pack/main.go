// Generate precompressed assets during builds, never at runtime.
package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"beam2pk/internal/web/pack/uifiles"
)

func main() {
	dir := flag.String("dir", ".", "path to internal/web")
	check := flag.Bool("check", false, "compare the generated files without writing")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := prepare(*dir, *check); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func prepare(dir string, check bool) error {
	static := filepath.Join(dir, "static")
	if err := validateInputs(static); err != nil {
		return err
	}
	plan, err := clientRouteData(filepath.Join(dir, "..", "..", "deployment", "keenetic", "data", "ru-lan.txt"))
	if err != nil {
		return err
	}
	if err := output(filepath.Join(dir, "share_routes.json"), append(plan, '\n'), check); err != nil {
		return err
	}
	for _, file := range uifiles.List() {
		path := filepath.Join(static, file.Name)
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		compressed, err := encode(raw)
		if err != nil {
			return err
		}
		if err := output(path+".gz", compressed, check); err != nil {
			return err
		}
	}
	return nil
}

// Reject orphaned copies and unrelated files before embedding static/*.
// No removal or automatic registration of unknown resources.
func validateInputs(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("expected a static directory at %s", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	allowed := make(map[string]bool)
	for _, file := range uifiles.List() {
		allowed[file.Name], allowed[file.Name+".gz"] = true, true
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] || !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected UI file %q in %s", entry.Name(), dir)
		}
		delete(allowed, entry.Name())
	}
	for _, file := range uifiles.List() {
		path := filepath.Join(dir, file.Name)
		if allowed[file.Name] {
			return fmt.Errorf("missing UI source %s", path)
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("invalid UI source %s", path)
		}
	}
	return nil
}

func encode(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	z, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	// No paths, timestamps, or host-specific OS in the gzip header.
	z.Header = gzip.Header{OS: 255}
	if _, err := z.Write(raw); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func output(path string, want []byte, check bool) error {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular output %s", path)
		}
		if info.Size() == int64(len(want)) {
			got, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if bytes.Equal(got, want) {
				return nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if check {
		return fmt.Errorf("missing or stale %s, run go generate ./internal/web", path)
	}
	// A failed write must never truncate the previous copy.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".beam2pk-ui-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(want); err == nil {
		err = tmp.Chmod(0644)
	}
	if closeErr := tmp.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}
