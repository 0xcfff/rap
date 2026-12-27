package resolve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/0xcfff/rap/internal/document"
)

const (
	defaultTimeout = 30 * time.Second
	// outputGrace is how long to wait for the end of the output once the
	// command has ended: a process it left behind can hold the pipe open.
	outputGrace = 2 * time.Second
)

// runCommand runs an external resolver, without a shell. Its standard output
// is the secret and never part of an error; its error output is, because the
// user needs it to see what is wrong.
func runCommand(ctx context.Context, e document.ExternalResolver, pointer string) (string, error) {
	timeout := e.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(runCtx, e.Command, pointer)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = outputGrace
	killed := false // set before Run returns
	kill := killTree(cmd)
	cmd.Cancel = func() error {
		err := kill()
		killed = err == nil
		return err
	}

	err := cmd.Run()
	switch {
	case err == nil:
		return trimLineBreak(stdout.String()), nil
	case ctx.Err() != nil:
		return "", ctx.Err()
	case killed:
		err = fmt.Errorf("no result after %v", timeout)
	case errors.Is(err, exec.ErrWaitDelay):
		err = errors.New("it has ended, but a process it started keeps its output open")
	}
	if message := strings.TrimSpace(stderr.String()); message != "" {
		err = fmt.Errorf("%w; its error output:\n%s", err, message)
	}
	return "", fmt.Errorf("command %s: %w", e.Command, err)
}
