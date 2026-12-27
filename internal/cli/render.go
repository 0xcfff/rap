package cli

import (
	"context"
	"slices"

	"github.com/0xcfff/rap"
)

func render(ctx context.Context, inv *Invocation, args []string) error {
	var (
		in               input
		values, profiles files
		template, output file
	)
	flags := newFlags("render")
	in.addTo(flags)
	addProfilesTo(flags, &profiles, "`file` with a complete profile whose secrets are readable, as unseal writes it")
	flags.Var(&template, "template", "template: a local `file`, or a full address with a version such as github.com/acme/infra//agent.tmpl@v1.0.0")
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
	case len(in.bindings) == 0 && len(profiles) == 0:
		return usagef("--bindings or --profile is required")
	case len(in.bindings) > 0 && len(profiles) > 0:
		return usagef("takes --bindings or --profile, not both")
	case len(profiles) > 1:
		return usagef("takes one profile; combine several with rap unseal")
	case template == "":
		return usagef("--template is required")
	case inv.StdoutIsTerminal && output == "" && !*fake:
		// Before anything is read. Whether the template prints a secret cannot
		// be told from its output, so this does not depend on it.
		return errTerminal
	}
	if err := keepInputs(inv, string(output), slices.Concat(in.files(), profiles, values, files{string(template)})); err != nil {
		return err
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
	var bindings []*rap.ResolvedBinding
	if len(profiles) > 0 {
		var read []rap.ProfileFile
		if read, err = readProfiles(inv, profiles); err == nil {
			bindings, err = rap.ResolveProfile(ctx, read[0], secrets)
		}
	} else {
		bindings, err = engine.Resolve(ctx, in.bindings, secrets)
	}
	if err != nil {
		return err
	}
	result, err := engine.Render(ctx, string(template), bindings, values)
	if err != nil {
		return err
	}
	if err := keepInputs(inv, string(output), engine.InputFiles()); err != nil {
		return err
	}
	return write(result)
}
