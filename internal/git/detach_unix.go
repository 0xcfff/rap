//go:build unix

package git

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// detach starts cmd in a session of its own: it has no terminal, on which ssh
// would ask for a password, and is ended together with its children.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
