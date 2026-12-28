package cli

import (
	"bytes"
	"context"
	"errors"

	"github.com/0xcfff/rap"
)

func show(ctx context.Context, inv *Invocation, args []string) error {
	var in input
	var (
		assignments []string
		id          string
	)
	fs := newFlags("show")
	in.addTo(fs)
	fs.Func("set", "`name=value` fills a variable of the policy for a try; can be repeated", func(s string) error {
		assignments = append(assignments, s)
		return nil
	})
	fs.Func("id", "`ID` of a policy, such as crm.api or crm.api@v1.2.0, to search for instead of giving its reference", func(s string) error {
		if s == "" {
			return errors.New("must not be empty")
		}
		id = s
		return nil
	})
	policies, err := parseFlags(inv, fs, args)
	if err != nil {
		return err
	}
	kinds := 0
	for _, given := range []bool{len(policies) > 0, id != "", len(in.bindings) > 0} {
		if given {
			kinds++
		}
	}
	switch {
	case kinds == 0:
		return usagef("nothing to show: give a policy reference, --id or --bindings")
	case kinds > 1:
		return usagef("takes only one of a policy reference, --id and --bindings")
	case len(policies) > 1:
		return usagef("takes one policy reference, not %d", len(policies))
	case len(in.bindings) > 0 && len(assignments) > 0:
		return usagef("--set works only with a policy reference or --id")
	}
	pairs, err := readPairs("--set", "name", assignments)
	if err != nil {
		return err
	}
	set := map[string]any{}
	for name, value := range pairs {
		set[name] = value
	}
	engine, err := in.engine(inv, "show")
	if err != nil {
		return err
	}

	var out bytes.Buffer
	if len(in.bindings) == 0 {
		var ref string
		if id == "" {
			ref = policies[0]
		} else {
			found, err := engine.FindPolicy(ctx, id)
			if err != nil {
				return err
			}
			ref = found.Reference
		}
		d, err := engine.Describe(ctx, ref, set)
		if err != nil {
			return err
		}
		writeDescription(&out, d)
	} else {
		list, err := in.load(engine)
		if err != nil {
			return err
		}
		bindings, err := engine.Resolve(ctx, list, rap.SkipSecrets)
		if err != nil {
			return err
		}
		for i, b := range bindings {
			if i > 0 {
				out.WriteString("\n")
			}
			writeBinding(&out, b)
		}
	}
	_, err = inv.Stdout.Write(out.Bytes())
	return err
}
