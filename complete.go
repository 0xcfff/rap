package rap

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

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
	conflicts, err := s.hostConflicts(ctx, c, m, given)
	if err != nil {
		return nil, err
	}
	open := s.stillOpen(m, given, conflicts)
	if len(conflicts) > 0 {
		var errs []error
		for _, name := range slices.Sorted(maps.Keys(conflicts)) {
			errs = append(errs, conflicts[name])
		}
		return nil, errors.Join(errs...)
	}
	s.engine.warnOfSchemes(open)
	addsNothing := len(open.Parameters)+len(open.Metadata) == 0
	if !addsNothing {
		if err := s.checkPolicy(ctx, c, m, open); err != nil {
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
	if err := s.openHosts(open, all, result); err != nil {
		return err
	}
	return s.warnOfHosts(ctx, m, open, given, result)
}

// stillOpen returns b without what m has already. What is left out is not read
// and not checked, so that several parties can use the same bindings. A plain
// value that differs gives a warning, unless conflicts has an error for it.
func (s *sealing) stillOpen(m mergedBinding, b document.Binding, conflicts map[string]error) document.Binding {
	b.Parameters, b.Metadata = maps.Clone(b.Parameters), maps.Clone(b.Metadata)
	leaveOut := func(from map[string]any, path, name string, final any, file string, canCompare bool) {
		mine, ok := from[name]
		if !ok {
			return
		}
		delete(from, name)
		if canCompare && !reflect.DeepEqual(mine, final) {
			s.engine.warn(b.Source.Errorf(diag.Join(path, name), "differs from the value in %s, which is final: yours is not used", file).Error())
		}
	}
	for _, f := range m.filled {
		leaveOut(b.Parameters, "parameters", f.Name, f.Value, f.Source.File, !f.Secret && conflicts[f.Name] == nil && s.isReadable(b.Parameters[f.Name]))
	}
	for _, name := range slices.Sorted(maps.Keys(m.binding.Metadata)) {
		leaveOut(b.Metadata, "metadata", name, m.binding.Metadata[name], "an earlier profile", true)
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
