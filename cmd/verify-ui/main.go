// Verify the exact offline UI in a cross-compiled router binary without
// running it or opening a listener. Run pack -check before compilation.
package main

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"beam2pk/internal/web/pack/uifiles"
)

func main() {
	dir := flag.String("dir", "internal/web", "web source directory")
	arch := flag.String("arch", "", "expected Linux GOARCH")
	flag.Parse()
	if *arch == "" || flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: verify-ui -arch arm64 <router binary>")
		os.Exit(2)
	}
	if err := verify(flag.Arg(0), *arch, *dir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func verify(path, arch, dir string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer f.Close()
	if !matchesTarget(arch, f.FileHeader) {
		return fmt.Errorf("wrong ELF for %s: %s %s %s", arch, f.Machine, f.Class, f.Data)
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return fmt.Errorf("expected a static router executable")
		}
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if info.Path != "beam2pk/cmd/beam2pk" {
		return fmt.Errorf("wrong main package %q", info.Path)
	}
	settings := make(map[string]string)
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if settings["GOOS"] != "linux" || settings["GOARCH"] != arch || settings["CGO_ENABLED"] != "0" {
		return fmt.Errorf("expected CGO_ENABLED=0 linux/%s", arch)
	}
	if arch == "arm" && settings["GOARM"] != "7" {
		return fmt.Errorf("expected GOARM=7")
	}
	if (arch == "mips" || arch == "mipsle") && settings["GOMIPS"] != "softfloat" {
		return fmt.Errorf("expected GOMIPS=softfloat")
	}
	files := []string{"share_routes.json"}
	for _, item := range uifiles.List() {
		raw := filepath.Join("static", item.Name)
		files = append(files, raw, raw+".gz")
	}
	for _, name := range files {
		want, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		if len(want) == 0 || !bytes.Contains(data, want) {
			return fmt.Errorf("missing or stale embedded asset %s", name)
		}
	}
	fmt.Printf("static linux/%s, %s, %d matching embedded files\n", arch, info.GoVersion, len(files))
	return nil
}
