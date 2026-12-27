package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/0xcfff/rap"
	"github.com/0xcfff/rap/internal/diag"
)

// stdinName is what errors call a profile that comes from the standard input.
const stdinName = "standard input"

var errUnsealTerminal = usagef("does not print secrets to a terminal; use --output with a file or a pipe")

func addProfilesTo(fs *flag.FlagSet, profiles *files, usage string) {
	fs.Var(profiles, "profile", usage+"; - reads from stdin")
}

// readProfiles reads the files given with --profile.
func readProfiles(inv *Invocation, names []string) ([]rap.ProfileFile, error) {
	var (
		r         []rap.ProfileFile
		fromStdin bool
	)
	for _, name := range names {
		if name != "-" {
			data, err := os.ReadFile(name)
			if err != nil {
				return nil, diag.FileError(name, err)
			}
			r = append(r, rap.ProfileFile{Name: name, Data: data})
			continue
		}
		if fromStdin {
			return nil, usagef("--profile - can be given only once")
		}
		fromStdin = true
		data, err := io.ReadAll(inv.Stdin)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s: %w", stdinName, err)
		}
		r = append(r, rap.ProfileFile{Name: stdinName, Data: data})
	}
	return r, nil
}

// openResult returns the function that writes the result to --output or stdout.
// terminal, if not nil, is the error for a terminal. It is called before
// anything secret is read.
func openResult(inv *Invocation, output string, terminal error) (func([]byte) error, error) {
	if output == "" {
		if inv.StdoutIsTerminal && terminal != nil {
			return nil, terminal
		}
		return func(data []byte) error { _, err := inv.Stdout.Write(data); return err }, nil
	}
	write, err := openOutput(inv, output, terminal == nil)
	if errors.Is(err, errTerminal) {
		return nil, terminal
	}
	return write, err
}

// keepProfiles refuses an output that would replace one of the input files: profiles
// are never changed.
func keepProfiles(output string, profiles []string) error {
	out, err := os.Stat(output)
	if output == "" || err != nil {
		return nil // nothing there to replace; other problems show when it is opened
	}
	for _, p := range profiles {
		if in, err := os.Stat(p); p != "-" && err == nil && os.SameFile(in, out) {
			return usagef("--output is one of the input files, which are never changed; give another one")
		}
	}
	return nil
}

// readMeta reads the values of --meta. Its errors do not quote them, which the
// errors of package flag would: also a key can be a secret in the wrong place.
func readMeta(entries []string) (map[string]string, error) {
	r := map[string]string{}
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			return nil, usagef("--meta needs key=value")
		}
		if _, ok := r[key]; ok {
			return nil, usagef("--meta is given twice for the same key")
		}
		r[key] = value
	}
	return r, nil
}

func seal(ctx context.Context, inv *Invocation, args []string) error {
	var (
		in                               input
		profiles, recipients, recipFiles files
		output                           file
		entries                          []string
	)
	fs := newFlags("seal")
	in.addTo(fs)
	addProfilesTo(fs, &profiles, "partial profile `file` to complete; if it completes another one, give that too")
	for _, name := range []string{"r", "recipient"} {
		fs.Var(&recipients, name, "public age `key` to seal for; can be repeated (default with --profile: those that the first profile names, which nothing proves; give -r if you know the key)")
	}
	for _, name := range []string{"R", "recipients-file"} {
		fs.Var(&recipFiles, name, "`file` with public age keys, one on each line; can be repeated")
	}
	fs.Func("meta", "`key=value` for the metadata of the profile, which everyone can read; can be repeated", func(s string) error {
		entries = append(entries, s)
		return nil
	})
	fs.Var(&output, "output", "`file` for the profile (default: stdout)")
	rest, err := parseFlags(inv, fs, args)
	if err != nil {
		return err
	}
	switch {
	case len(rest) > 0:
		return usagef("takes no arguments, only flags")
	case len(in.bindings) == 0:
		return usagef("--bindings is required")
	case len(recipients)+len(recipFiles)+len(profiles) == 0:
		return usagef("--recipient or --recipients-file is required")
	}
	meta, err := readMeta(entries)
	if err != nil {
		return err
	}
	if err := keepProfiles(string(output), profiles); err != nil {
		return err
	}
	write, err := openResult(inv, string(output), nil)
	if err != nil {
		return err
	}
	for _, f := range recipFiles {
		more, err := rap.ReadRecipients(f)
		if err != nil {
			return err
		}
		recipients = append(recipients, more...)
	}
	completes, err := readProfiles(inv, profiles)
	if err != nil {
		return err
	}
	engine, err := in.engine(inv, "seal")
	if err != nil {
		return err
	}
	result, err := engine.Seal(ctx, in.bindings, rap.SealOptions{
		Recipients: recipients, Metadata: meta, Completes: completes,
	})
	if err != nil {
		return err
	}
	return write(result)
}

func unseal(ctx context.Context, inv *Invocation, args []string) error {
	var (
		profiles    files
		key, output file
	)
	fs := newFlags("unseal")
	addProfilesTo(fs, &profiles, "sealed profile `file`; repeat it for all profiles that belong together, in any order")
	fs.Var(&key, "private-key", "`file` with your private age key (default: the usual SOPS places, such as SOPS_AGE_KEY_FILE)")
	fs.Var(&output, "output", "`file` for the result, which only its owner can read (default: stdout)")
	fs.Bool("offline", false, "has no effect: a profile needs nothing else")
	rest, err := parseFlags(inv, fs, args)
	if err != nil {
		return err
	}
	switch {
	case len(rest) > 0:
		return usagef("takes no arguments, only flags")
	case len(profiles) == 0:
		return usagef("--profile is required")
	}
	if err := keepProfiles(string(output), slices.Concat(profiles, files{string(key)})); err != nil {
		return err
	}
	write, err := openResult(inv, string(output), errUnsealTerminal)
	if err != nil {
		return err
	}
	sealed, err := readProfiles(inv, profiles)
	if err != nil {
		return err
	}
	result, err := rap.Unseal(ctx, sealed, rap.UnsealOptions{PrivateKeyFile: string(key)})
	if err != nil {
		return err
	}
	return write(result)
}
