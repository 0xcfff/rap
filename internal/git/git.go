// Package git downloads single versions of Git repositories into a cache and
// reads files from them, with the installed git command.
//
// Repositories, tags and files are other people's. Nothing is ever checked out:
// files are read from the object database, so hooks, filters, LFS, submodules
// and symbolic links of a repository have no effect. Credentials come from the
// user's own git setup, which is also free to redirect addresses.
package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// settings are given to every git command and win over the user's own.
var settings = []string{
	"-c", "core.hooksPath=" + os.DevNull, // the user's hooks are not for the cache
	"-c", "core.fsmonitor=false",
	"-c", "credential.interactive=false",
	"-c", "fetch.unpackLimit=1", // keep the pack instead of many small files
	"-c", "fetch.writeCommitGraph=false",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
}

// forced are the variables given to every git command. No prompt can appear:
// the command has no terminal either, see detach.
var forced = []string{
	"GIT_TERMINAL_PROMPT=0",
	"GIT_ASKPASS=", // empty also turns core.askPass and SSH_ASKPASS off
	"SSH_ASKPASS_REQUIRE=never",
	"GCM_INTERACTIVE=never",
	"GIT_NO_REPLACE_OBJECTS=1",
}

// removed are variables that would point git at another repository, as they do
// when rap runs in a git hook, or prompt.
var removed = []string{
	"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_NAMESPACE", "GIT_PREFIX",
	"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_QUARANTINE_PATH",
	"GIT_SHALLOW_FILE", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE", "GIT_DEFAULT_HASH",
	"GIT_CURL_VERBOSE", "SSH_ASKPASS",
}

// environment returns the environment of a git command. extra wins.
func environment(process, extra []string) []string {
	// Transports such as ext:: run commands, and file:// reads this machine.
	// The user can allow others, for example for a redirect to a mirror.
	env := []string{"GIT_ALLOW_PROTOCOL=https:ssh"}
	for _, v := range process {
		name, _, _ := strings.Cut(v, "=")
		// Traces go to the error output and can hold credentials.
		if !slices.Contains(removed, name) && !strings.HasPrefix(name, "GIT_TRACE") {
			env = append(env, v)
		}
	}
	return slices.Concat(env, forced, extra) // of equal names the last one counts
}

// run runs git on the repository in dir and returns its standard output. args
// must have "--" before everything that comes from a user's file.
func (s *Store) run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "git", slices.Concat(settings, args)...)
	cmd.Dir = dir
	cmd.Env = append(environment(os.Environ(), s.Env), "GIT_DIR="+dir)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 2 * time.Second
	detach(cmd)
	err := cmd.Run()
	switch {
	case err == nil:
		return stdout.Bytes(), nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, exec.ErrNotFound):
		return nil, errors.New("the command git is not installed or not in PATH")
	}
	err = fmt.Errorf("git %s: %w", args[0], err)
	if message := clean(stderr.String()); message != "" {
		err = fmt.Errorf("%w; its error output:\n%s", err, message)
	}
	return nil, err
}

var anyURL = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://\S*`)

// clean prepares git's error output for the user. A redirect in the user's git
// setup can put credentials anywhere into a URL, so none is shown. A part of
// the text comes from the server and must not control the terminal.
func clean(output string) string {
	output = strings.Map(func(r rune) rune {
		switch {
		case r == '\r':
			return '\n'
		case r == '\n' || r == '\t' || unicode.IsPrint(r):
			return r
		}
		return -1
	}, output)
	output = strings.TrimSpace(anyURL.ReplaceAllStringFunc(output, func(url string) string {
		return "<url>" + url[len(strings.TrimRight(url, "':,.")):] // the punctuation after it
	}))
	const limit = 4000
	if len(output) > limit {
		output = strings.ToValidUTF8(output[:limit], "") + "..."
	}
	return output
}
