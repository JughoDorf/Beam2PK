package main

import (
	"debug/elf"
	"testing"
)

func TestRouterELF(t *testing.T) {
	for arch, h := range map[string]elf.FileHeader{
		"arm":    {Machine: elf.EM_ARM, Class: elf.ELFCLASS32, Data: elf.ELFDATA2LSB},
		"arm64":  {Machine: elf.EM_AARCH64, Class: elf.ELFCLASS64, Data: elf.ELFDATA2LSB},
		"mips":   {Machine: elf.EM_MIPS, Class: elf.ELFCLASS32, Data: elf.ELFDATA2MSB},
		"mipsle": {Machine: elf.EM_MIPS, Class: elf.ELFCLASS32, Data: elf.ELFDATA2LSB},
	} {
		for _, target := range []string{"arm64", "arm", "mips", "mipsle", "amd64"} {
			if matchesTarget(target, h) != (target == arch) {
				t.Errorf("%s as %s", arch, target)
			}
		}
		h.Class = elf.ELFCLASSNONE
		if matchesTarget(arch, h) {
			t.Errorf("%s accepted invalid ELF class", arch)
		}
	}
}
