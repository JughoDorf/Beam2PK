package watchdog

import (
	"os/exec"
	"syscall"
)

func parentBound(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM} }
