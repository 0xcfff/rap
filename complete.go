package rap

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

// This file is the part of Seal for SealOptions.Completes: what a second or later
// party adds to the partial bindings of a chain.

// complete adds the values that the bindings give to those of the chain.
func (s *sealing) complete(ctx context.Context, c chain, bindings []document.Binding) error {
	merged, err := c.merge()
	if err != nil {
		return err
	}
	// Problems of the chain itself come first: they are not the user's.
	resolved, err := c.evaluate(ctx, merged, policy.RequireNothing)
	if err != nil {
		return err
	}
	checked := slices.Clone(resolved)
	first := c[0].name
	var errs []error
	for _, b := range bindings {
		i := slices.IndexFunc(merged, func(m mergedBinding) bool { return m.binding.ID == b.ID })
		if i < 0 {
			s.engine.warn(b.Source.Errorf("id", "there is no such binding in %s: it is left out", first).Error())
			continue
		}
		if !merged[i].partial {
			if err := s.warnOfComplete(ctx, c, merged[i], b); err != nil {
				return err
			}
			continue
		}
		a, err := s.add(ctx, c, merged[i], b)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		checked[i] = a.unread
		if a.read == nil {
			continue
		}
		resolved[i] = a.read
		s.addSecrets(a.filled)
		s.out.Bindings = append(s.out.Bindings, a.out)
	}
	if len(errs) == 0 && len(s.out.Bindings) == 0 {
		return fmt.Errorf("nothing is left to add to %s: what the bindings give is there already, or not in it", first)
	}
	return s.finish(errs, resolved, checked)
}

// warnOfComplete warns if b, which is left out as m is complete, would send its
// secrets to other hosts. It says nothing if that is not known: nothing is read for
// it, and b may be meant for others and name a policy that this party lacks. The
// error is only that of ctx.
func (s *sealing) warnOfComplete(ctx context.Context, c chain, m mergedBinding, b document.Binding) error {
	theirs, err := c.evaluator().Outline(ctx, m.binding, m.filled)
	if err != nil {
		return ctx.Err()
	}
	mine, err := s.engine.evaluator.Outline(ctx, b, s.unread(b))
	if err != nil {
		return ctx.Err()
	}
	if hostsDiffer(mine.Default.Hosts, theirs.Default.Hosts) {
		s.engine.warn(b.Source.Errorf("id", "is complete in %s, so yours is not used, but the hosts differ: %s there, %s in yours",
			c[0].name, hostList(theirs.Default.Hosts), hostList(mine.Default.Hosts)).Error())
	}
	return nil
}

// hostsDiffer reports whether one of two lists has a host that the other cannot
// have. An expression in a list can be any host.
func hostsDiffer(a, b []string) bool {
	isOpen := func(host string) bool { return strings.Contains(host, "{{") }
	lacks := func(a, b []string) bool {
		return !slices.ContainsFunc(b, isOpen) && slices.ContainsFunc(a, func(host string) bool { return !isOpen(host) && !slices.Contains(b, host) })
	}
	return lacks(a, b) || lacks(b, a)
}

// unread returns the parameters of b with a stand-in for each that is behind a
// pointer or a secret.
func (s *sealing) unread(b document.Binding) []policy.Filled {
	var r []policy.Filled
	for _, name := range slices.Sorted(maps.Keys(b.Parameters)) {
		v := b.Parameters[name]
		r = append(r, policy.Filled{
			Name: name, Value: v, StandIn: !s.isReadable(v), Source: b.Source, Field: diag.Join("parameters", name),
		})
	}
	return r
}

// addition is what one binding adds to a partial one.
type addition struct {
	// unread is the result without what is behind pointers.
	unread *ResolvedBinding
	// The others are empty if nothing is added. read is the result with
	// everything, filled what is new in it, and out the same for the new profile.
	read   *ResolvedBinding
	filled []policy.Filled
	out    document.ProfileBinding
}

// add checks what given, a binding as the caller made it, adds to m, and reads
// it. No secret is read if something is wrong without it.
func (s *sealing) add(ctx context.Context, c chain, m mergedBinding, given document.Binding) (*addition, error) {
	final, err := c.evaluator().Outline(ctx, m.binding, m.filled)
	if err != nil {
		return nil, err
	}
	conflicts, err := s.targetConflicts(ctx, c.evaluator(), m.binding, m.filled, given, final)
	if err != nil {
		return nil, err
	}
	open := s.stillOpen(m, given, final, conflicts)
	if len(conflicts) > 0 {
		return nil, inOrder(conflicts)
	}
	s.engine.warnOfSchemes(open)
	addsNothing := len(open.Parameters)+len(open.Metadata) == 0
	if !addsNothing {
		if err := s.checkPolicy(ctx, c, m, given, open); err != nil {
			return nil, err
		}
	}
	unread, result, err := fillOpen(ctx, c, m, open, s.engine.pointers(SkipSecrets))
	if err != nil {
		return nil, err
	}
	if addsNothing {
		return &addition{unread: result}, nil
	}
	if hasSecret(unread) {
		if err := s.checkTarget(ctx, c, m, given, open, unread); err != nil {
			return nil, err
		}
	}
	a := &addition{unread: result}
	if a.filled, a.read, err = fillOpen(ctx, c, m, open, s.pointers()); err != nil {
		return nil, err
	}
	a.out = document.ProfileBinding{
		Source: given.Source, ID: given.ID, ResolvedFrom: m.resolvedFrom, Policy: m.binding.Policy, Partial: true, Metadata: open.Metadata,
	}
	setFilled(&a.out, a.filled)
	return a, nil
}

// fillOpen gives the values of open to the policy that the chain carries. It
// returns them, and what they and those of m give together.
func fillOpen(ctx context.Context, c chain, m mergedBinding, open document.Binding, from policy.Pointers) ([]policy.Filled, *ResolvedBinding, error) {
	evaluator := c.evaluator()
	open.Policy = m.binding.Policy
	filled, err := evaluator.Fill(ctx, open, from)
	if err != nil {
		return nil, nil, err
	}
	require := policy.RequireNoDefault
	if open.Partial {
		require = policy.RequireNothing
	}
	r, err := evaluator.EvaluateFilled(ctx, open, slices.Concat(m.filled, filled), require)
	return filled, r, err
}

// checkTarget looks at where the secrets in unread go, which open adds to m.
func (s *sealing) checkTarget(ctx context.Context, c chain, m mergedBinding, given, open document.Binding, unread []policy.Filled) error {
	all := slices.Concat(m.filled, unread)
	carried := open
	carried.Policy = m.binding.Policy
	result, err := c.evaluator().Outline(ctx, carried, all)
	if err != nil {
		return err
	}
	if err := s.openHosts(open, given, m.filled, all, result); err != nil {
		return err
	}
	return s.warnOfTarget(ctx, m, open, given, result)
}

// stillOpen returns b without what m has already. What is left out is not read
// and not checked, so that several parties can use the same bindings. A plain
// value that differs, or that cannot be compared because m has a secret, gives a
// warning. There is none if something else tells it: an error in conflicts, or
// openHosts for a host that is a secret. final is what m gives.
func (s *sealing) stillOpen(m mergedBinding, b document.Binding, final *policy.Outline, conflicts map[string]error) document.Binding {
	b.Parameters, b.Metadata = maps.Clone(b.Parameters), maps.Clone(b.Metadata)
	leaveOut := func(from map[string]any, path, name string) (mine any, isReadable bool, warn func(string, ...any)) {
		mine, ok := from[name]
		delete(from, name)
		return mine, ok && s.isReadable(mine), func(format string, args ...any) {
			s.engine.warn(b.Source.Errorf(diag.Join(path, name), format, args...).Error())
		}
	}
	const differs = "differs from the value in %s, which is final: yours is not used"
	hidden := map[string]func(){}
	for _, f := range m.filled {
		mine, isReadable, warn := leaveOut(b.Parameters, "parameters", f.Name)
		switch {
		case !isReadable || conflicts[f.Name] != nil:
		case !f.Secret && !reflect.DeepEqual(mine, f.Value):
			warn(differs, f.Source.File)
		case f.Secret && final.Core != RenderSecrets: // where everything is secret, also for this party
			hidden[f.Name] = func() {
				warn("is a secret in %s and final, so it cannot be compared: yours is not used", f.Source.File)
			}
		}
	}
	addsSecret := false
	for name := range b.Parameters {
		addsSecret = addsSecret || final.Secret[name]
	}
	for _, name := range slices.Sorted(maps.Keys(hidden)) {
		if !addsSecret || !final.HostVars[name] && !final.SSLModeVars[name] {
			hidden[name]()
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m.binding.Metadata)) {
		if mine, isReadable, warn := leaveOut(b.Metadata, "metadata", name); isReadable && !reflect.DeepEqual(mine, m.binding.Metadata[name]) {
			warn(differs, "an earlier profile")
		}
	}
	return b
}

// isReadable reports whether a value of a binding is neither a pointer nor a
// Secret, so that it can be compared and shown.
func (s *sealing) isReadable(value any) bool {
	_, isSecret := value.(SecretValue)
	return !isSecret && !s.isPointer(value)
}

func (s *sealing) isPointer(value any) bool {
	text, ok := value.(string)
	return ok && s.pointers().IsPointer(text)
}
