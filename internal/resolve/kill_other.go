//go:build !unix

package resolve

import "os/exec"

// killTree returns a function that ends cmd. There are no process groups here,
// so children of the command can survive it.
func killTree(cmd *exec.Cmd) func() error {
	return func() error { return cmd.Process.Kill() }
}
