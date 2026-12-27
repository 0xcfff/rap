package cli

import (
	"context"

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
		return errTerminal
	}
	write := func(data []byte) error { _, err := inv.Stdout.Write(data); return err }
	if output != "" {
		if write, err = openOutput(inv, string(output), *fake); err != nil {
			return err
		}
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
	return write(result)
}
