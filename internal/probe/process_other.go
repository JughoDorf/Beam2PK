//go:build !windows && !linux

package probe

import "os/exec"

func hide(*exec.Cmd) {}

func own(*exec.Cmd) (func(), error) { return func() {}, nil }
