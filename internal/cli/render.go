package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/0xcfff/rap"
)

func render(ctx context.Context, inv *Invocation, args []string) error {
	var (
		in               input
		values           files
		template, output file
	)
	flags := newFlags("render")
	in.addTo(flags)
	in.addProfileTo(flags)
	flags.Var(&template, "template", "template `file`")
	flags.Var(&values, "values", "YAML `file` with extra values for the template, not secret; can be repeated, the later one wins")
	flags.Var(&output, "output", "`file` for the result, which only its owner can read (default: stdout)")
	fake := flags.Bool("fake-secrets", false, "replace every secret with a made-up value and read none")
	rest, err := parseFlags(inv, flags, args)
	if err != nil {
		return err
	}
	switch {
	case len(rest) > 0:
		return usagef("takes no arguments, only flags")
	case len(in.bindings) == 0 && in.profile == "":
		return usagef("--bindings is required")
	case template == "":
		return usagef("--template is required")
	case inv.StdoutIsTerminal && output == "" && !*fake:
		// Before anything is read. Whether the template prints a secret cannot
		// be told from its output, so this does not depend on it.
		return usagef("does not print secrets to a terminal; use --output or a pipe, or try it with --fake-secrets")
	}
	engine, err := in.engine(inv, "render")
	if err != nil {
		return err
	}

	secrets := rap.ReadSecrets
	if *fake {
		secrets = rap.FakeSecrets
	}
	bindings, err := engine.Resolve(ctx, in.bindings, secrets)
	if err != nil {
		return err
	}
	result, err := engine.Render(ctx, string(template), bindings, values)
	if err != nil {
		return err
	}
	if output == "" {
		_, err = inv.Stdout.Write(result)
		return err
	}
	if err := writePrivate(string(output), result); err != nil {
		// Without the name of the temporary file.
		if p, ok := errors.AsType[*fs.PathError](err); ok {
			err = p.Err
		} else if l, ok := errors.AsType[*os.LinkError](err); ok {
			err = l.Err
		}
		return fmt.Errorf("cannot write %s: %w", output, err)
	}
	return nil
}

// writePrivate writes a file with mode 0600. It writes a new file and moves it
// into place, so an existing one is either replaced as a whole or unchanged,
// and whoever has the old one open does not see the new content.
func writePrivate(path string, data []byte) (err error) {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		// A device or named pipe cannot be replaced; a folder gives an error.
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return errors.Join(err, f.Close())
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".rap-*") // has mode 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
