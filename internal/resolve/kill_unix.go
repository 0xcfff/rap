//go:build unix

package resolve

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// killTree starts cmd in a process group of its own and returns a function
// that ends the whole group, so that children of a script do not survive it.
func killTree(cmd *exec.Cmd) func() error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
