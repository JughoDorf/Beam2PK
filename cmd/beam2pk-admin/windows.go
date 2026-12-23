//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

func hide(p *exec.Cmd) { p.SysProcAttr = &syscall.SysProcAttr{HideWindow: true} }
