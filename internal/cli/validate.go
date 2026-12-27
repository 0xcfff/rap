package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/0xcfff/rap"
)

func validate(ctx context.Context, inv *Invocation, args []string) error {
	var in input
	fs := newFlags("validate")
	in.addTo(fs)
	in.addProfileTo(fs)
	policies, err := parseFlags(inv, fs, args)
	if err != nil {
		return err
	}
	if len(policies) == 0 && len(in.bindings) == 0 && in.profile == "" {
		return usagef("nothing to check: give --bindings or policy references")
	}
	engine, err := in.engine(inv, "validate")
	if err != nil {
		return err
	}

	var errs []error
	for _, ref := range policies {
		_, err := engine.Describe(ctx, ref, nil)
		errs = append(errs, err)
	}
	bindings, err := engine.Resolve(ctx, in.bindings, rap.SkipSecrets)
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
	_, err = fmt.Fprintf(inv.Stdout, "valid: %s\n", strings.Join(checked, ", "))
	return err
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
