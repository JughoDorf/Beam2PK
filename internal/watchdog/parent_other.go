//go:build !linux

package watchdog

import "os/exec"

func parentBound(*exec.Cmd) {}
