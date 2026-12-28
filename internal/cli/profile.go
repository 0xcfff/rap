package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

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

func seal(ctx context.Context, inv *Invocation, args []string) error {
	var (
		in                               input
		profiles, recipients, recipFiles files
		output                           file
		entries                          []string
		force                            bool
	)
	fs := newFlags("seal")
	in.addTo(fs)
	addProfilesTo(fs, &profiles, "partial profile `file` to complete; if it completes another one, give that too")
	for _, name := range []string{"r", "recipient"} {
		fs.Var(&recipients, name, "public age `key` to seal for; can be repeated. With --profile the keys are those of the first profile, and others here are an error")
	}
	for _, name := range []string{"R", "recipients-file"} {
		fs.Var(&recipFiles, name, "`file` with public age keys for the same, one on each line; can be repeated")
	}
	fs.Func("meta", "`key=value` for the metadata of the profile, which everyone can read; can be repeated", func(s string) error {
		entries = append(entries, s)
		return nil
	})
	fs.Var(&output, "output", "`file` for the profile (default: stdout)")
	fs.BoolVar(&force, "force", false, "write the profile also if a secret is in a field that everyone can read, if a host that it goes to is still open or hidden in an earlier profile, or if the sslmode is hidden there, with a warning; changes nothing else")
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
	meta, err := readPairs("--meta", "key", entries)
	if err != nil {
		return err
	}
	engine, err := in.engine(inv, "seal")
	if err != nil {
		return err
	}
	if err := keepInputs(inv, string(output), slices.Concat(engine.InputFiles(), in.files(), profiles, recipFiles)); err != nil {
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
	options := rap.SealOptions{Recipients: recipients, Metadata: meta, Completes: completes}
	if force {
		options.OnRisk = func(risk error) bool {
			warn(inv, "seal", risk.Error())
			return true
		}
	}
	bindings, err := in.load(engine)
	if err != nil {
		return err
	}
	result, err := engine.Seal(ctx, bindings, options)
	if err != nil {
		return err
	}
	if err := keepInputs(inv, string(output), engine.InputFiles()); err != nil {
		return err
	}
	return write(result)
}

// usualKeyFiles are the files in which SOPS looks for private age keys.
func usualKeyFiles() files {
	names := files{os.Getenv("SOPS_AGE_KEY_FILE")}
	if dir, err := os.UserConfigDir(); err == nil {
		names = append(names, filepath.Join(dir, "sops", "age", "keys.txt"))
	}
	return names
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
	keys := files{string(key)}
	if key == "" {
		keys = usualKeyFiles()
	}
	if err := keepInputs(inv, string(output), slices.Concat(profiles, keys)); err != nil {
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
