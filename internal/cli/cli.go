// Package cli is the rap command, runnable in-process: everything it reads
// from or writes to the outside comes in through Invocation, except files.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// Exit codes.
const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

// Invocation is one run of the command.
type Invocation struct {
	Args   []string // without the program name
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// StdoutIsTerminal makes render and unseal refuse to print secrets.
	StdoutIsTerminal bool
	// IsTerminal says whether an open file is a terminal, for --output.
	IsTerminal func(*os.File) bool
}

// command runs with the arguments after its name. Wrong usage is reported with
// usagef, everything else with any other error.
type command struct {
	name, summary string
	run           func(ctx context.Context, inv *Invocation, args []string) error
}

func commands() []command {
	return []command{
		{"validate", "check policies, bindings and profiles", validate},
		{"show", "show what a policy needs or what a binding resolves to", show},
		{"render", "write files from bindings or a profile through a template", render},
		{"seal", "write a profile for a recipient, or complete a partial one", seal},
		{"unseal", "open a profile with the recipient's private key", unseal},
		{"fetch", "download the referenced policies and templates to the cache", fetch},
		{"version", "show the tool and format versions", version},
	}
}

// flagNames has the flag for each option that an error of the library names.
var flagNames = strings.NewReplacer(
	"SealOptions: ", "--meta: ", // it has no other option with fields
	"Describe(set): ", "--set: ",
	"Options.CacheDir", "--cache-dir",
	"UnsealOptions.PrivateKeyFile or PrivateKey", "--private-key",
)

// Run executes the command and returns its exit code.
func Run(ctx context.Context, inv Invocation) int {
	if len(inv.Args) == 0 {
		usage(inv.Stderr)
		return exitUsage
	}
	name, args := inv.Args[0], inv.Args[1:]
	switch name {
	case "help", "-h", "-help", "--help":
		usage(inv.Stdout)
		return exitOK
	}
	for _, c := range commands() {
		if c.name != name {
			continue
		}
		err := c.run(ctx, &inv, args)
		var wrong usageError
		switch {
		case err == nil, errors.Is(err, flag.ErrHelp):
			return exitOK
		}
		fmt.Fprintf(inv.Stderr, "rap %s: %s\n", name, flagNames.Replace(err.Error()))
		if errors.As(err, &wrong) {
			return exitUsage
		}
		return exitFailed
	}
	fmt.Fprintf(inv.Stderr, "rap: unknown command %q\n", name)
	usage(inv.Stderr)
	return exitUsage
}

func usage(w io.Writer) {
	fmt.Fprint(w, "Usage: rap <command> [flags]\n\nCommands:\n")
	for _, c := range commands() {
		fmt.Fprintf(w, "  %-10s %s\n", c.name, c.summary)
	}
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error {
	return usageError{fmt.Sprintf(format, args...)}
}

// newFlags returns an empty flag set for a command; parse it with parseFlags.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("rap "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseFlags parses args and returns the positional ones. Unlike flag alone it
// accepts flags after them, as in "rap show POLICY --set a=b". Help goes to
// stdout.
func parseFlags(inv *Invocation, fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprintf(inv.Stdout, "Usage of %s:\n", fs.Name())
				fs.SetOutput(inv.Stdout)
				fs.PrintDefaults()
				return nil, err
			}
			return nil, usagef("%v", err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(positional, rest...), nil
		}
		positional, args = append(positional, rest[0]), rest[1:]
	}
}
