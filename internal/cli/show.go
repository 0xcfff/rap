package cli

import (
	"bytes"
	"context"
	"slices"
	"strings"

	"github.com/0xcfff/rap"
)

func show(ctx context.Context, inv *Invocation, args []string) error {
	var in input
	// The values are checked after parsing: errors of package flag quote
	// them. A name can be a secret in the wrong place too.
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
	set := map[string]any{}
	for _, a := range assignments {
		name, value, ok := strings.Cut(a, "=")
		if !ok || name == "" {
			return usagef("--set needs name=value")
		}
		if _, ok := set[name]; ok {
			return usagef("--set is given twice for the same name")
		}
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
		bindings, err := engine.Resolve(ctx, in.bindings, rap.SkipSecrets)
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
	fixed := slices.Concat(b.Parameters, b.Pending)
	slices.SortFunc(fixed, func(a, b rap.Parameter) int { return strings.Compare(a.Name, b.Name) })
	writeFixed(out, fixed)
}
