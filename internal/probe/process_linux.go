package probe

import (
	"os/exec"
	"syscall"
)

func hide(c *exec.Cmd)              { c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} }
func own(*exec.Cmd) (func(), error) { return func() {}, nil }
