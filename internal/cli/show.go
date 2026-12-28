package cli

import (
	"bytes"
	"context"
	"slices"

	"github.com/0xcfff/rap"
)

func show(ctx context.Context, inv *Invocation, args []string) error {
	var in input
	var assignments []string
	fs := newFlags("show")
	in.addTo(fs)
	fs.Func("set", "`name=value` fills a variable of the policy for a try; can be repeated", func(s string) error {
		assignments = append(assignments, s)
		return nil
	})
	policies, err := parseFlags(inv, fs, args)
	if err != nil {
		return err
	}
	switch {
	case len(policies)+len(in.bindings) == 0:
		return usagef("nothing to show: give a policy reference or --bindings")
	case len(policies) > 1:
		return usagef("takes one policy reference, not %d", len(policies))
	case len(policies) == 1 && len(in.bindings) > 0:
		return usagef("takes a policy reference or --bindings, not both")
	case len(policies) == 0 && len(assignments) > 0:
		return usagef("--set works only with a policy reference")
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
	if len(policies) == 1 {
		d, err := engine.Describe(ctx, policies[0], set)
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

func writeDescription(out *bytes.Buffer, d *rap.Description) {
	writeChain(out, d.Chain)
	if d.Chain[len(d.Chain)-1] == rap.RenderSecrets && len(d.Fixed) == 0 {
		out.WriteString("\nFill in:\n  any names, all secret\n")
	}
	writeOpen(out, d.Open)
	writeFixed(out, d.Fixed)
}

func writeBinding(out *bytes.Buffer, b *rap.ResolvedBinding) {
	out.WriteString(b.ID + ": ")
	writeChain(out, slices.Compact([]string{b.ResolvedFrom, b.Policy}))
	writeOpen(out, b.Open)
	fixed := b.Parameters
	if len(b.Open) > 0 {
		fixed = b.Fixed
	}
	writeFixed(out, fixed)
}
