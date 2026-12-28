package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/0xcfff/rap"
)

func validate(ctx context.Context, inv *Invocation, args []string) error {
	var (
		in       input
		profiles files
	)
	fs := newFlags("validate")
	in.addTo(fs)
	addProfilesTo(fs, &profiles, "profile `file`, sealed or not; repeat it for all profiles that belong together")
	policies, err := parseFlags(inv, fs, args)
	if err != nil {
		return err
	}
	if len(policies) == 0 && len(in.bindings) == 0 && len(profiles) == 0 {
		return usagef("nothing to check: give --bindings, --profile or policy references")
	}
	engine, err := in.engine(inv, "validate")
	if err != nil {
		return err
	}

	seen := map[string]bool{} // a policy can be given and used by bindings
	warn := func(warnings []error) {
		for _, w := range warnings {
			if text := w.Error(); !seen[text] {
				seen[text] = true
				fmt.Fprintf(inv.Stderr, "rap validate: warning: %s\n", text)
			}
		}
	}
	var errs []error
	for _, ref := range policies {
		d, err := engine.Describe(ctx, ref, nil)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		warn(d.Unused)
	}
	list, err := in.load(engine)
	errs = append(errs, err)
	bindings, err := engine.Resolve(ctx, list, rap.SkipSecrets)
	errs = append(errs, err)
	warn(rap.Warnings(bindings))
	read, err := readProfiles(inv, profiles)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	warnings, err := rap.CheckProfiles(ctx, read)
	warn(warnings)
	if err := errors.Join(append(errs, err)...); err != nil {
		return err
	}

	var checked []string
	if len(in.bindings) > 0 {
		checked = append(checked, count(len(bindings), "binding", "bindings"))
	}
	if len(policies) > 0 {
		checked = append(checked, count(len(policies), "policy", "policies"))
	}
	if len(profiles) > 0 {
		checked = append(checked, count(len(profiles), "profile", "profiles"))
	}
	_, err = fmt.Fprintf(inv.Stdout, "valid: %s\n", strings.Join(checked, ", "))
	return err
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
