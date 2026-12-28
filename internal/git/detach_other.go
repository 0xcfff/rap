//go:build !unix

package git

import "os/exec"

// detach does nothing here: there are no sessions.
func detach(*exec.Cmd) {}
