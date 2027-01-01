package main

import "debug/elf"

// Check the actual executable as well as the Go build record. In particular,
// uname -m may be the same on both byte orders of a MIPS router.
func matchesTarget(arch string, h elf.FileHeader) bool {
	switch arch {
	case "arm64":
		return h.Machine == elf.EM_AARCH64 && h.Class == elf.ELFCLASS64 && h.Data == elf.ELFDATA2LSB
	case "arm":
		return h.Machine == elf.EM_ARM && h.Class == elf.ELFCLASS32 && h.Data == elf.ELFDATA2LSB
	case "mips", "mipsle":
		order := elf.ELFDATA2MSB
		if arch == "mipsle" {
			order = elf.ELFDATA2LSB
		}
		return h.Machine == elf.EM_MIPS && h.Class == elf.ELFCLASS32 && h.Data == order
	}
	return false
}
