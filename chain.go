package rap

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/render"
	"github.com/0xcfff/rap/internal/sopsfile"
)

// chain is a first profile and those that complete it, each the one before.
type chain []linkedProfile

type linkedProfile struct {
	name    string
	hash    string
	data    []byte
	profile *document.Profile
}

// link reads profiles and puts them in order.
func link(files []ProfileFile) (chain, error) {
	var (
		all  chain
		errs []error
	)
	for _, f := range files {
		p, err := document.ReadProfile(f.Name, f.Data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		all = append(all, linkedProfile{f.Name, fmt.Sprintf("sha256:%x", sha256.Sum256(f.Data)), f.Data, p})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	next := map[string]linkedProfile{} // by what they complete; "" for a first one
	for i, p := range all {
		completes := p.profile.Completes
		if slices.ContainsFunc(all[:i], func(o linkedProfile) bool { return o.hash == p.hash }) {
			return nil, &diag.Error{File: p.name, Reason: "is given twice"}
		}
		if completes != "" && !slices.ContainsFunc(all, func(o linkedProfile) bool { return o.hash == completes }) {
			return nil, p.profile.Source.Errorf("completes", "the profile that this one completes is missing, or was changed: no given file has the hash %s", completes)
		}
		if other, ok := next[completes]; ok {
			if completes == "" {
				return nil, &diag.Error{File: p.name, Reason: fmt.Sprintf("does not belong to %s: both are first profiles", other.name)}
			}
			return nil, p.profile.Source.Errorf("completes", "%s completes the same profile; only one can", other.name)
		}
		next[completes] = p
	}
	// Exactly one is a first profile: a file cannot contain its own hash.
	var c chain
	for p, ok := next[""]; ok; p, ok = next[p.hash] {
		c = append(c, p)
	}
	return c, nil
}

func (c chain) sealed() error {
	var errs []error
	for _, p := range c {
		if p.profile.Sealed == nil {
			errs = append(errs, &diag.Error{File: p.name, Reason: "is not sealed"})
		}
	}
	return errors.Join(errs...)
}

// checkRecipients checks the recipients of the sealed profiles. They come from
// someone else and must not be shown before.
func (c chain) checkRecipients() error {
	var errs []error
	for _, p := range c {
		if p.profile.Sealed == nil {
			continue
		}
		for i, r := range p.profile.Sealed.Recipients {
			if err := sopsfile.CheckRecipient(r.Key); err != nil {
				errs = append(errs, p.profile.Sealed.Source.Errorf(fmt.Sprintf("sops.age[%d].recipient", i), "%v", err))
			}
		}
	}
	return errors.Join(errs...)
}

// evaluator finds only the policies in the profile.
func (c chain) evaluator() *policy.Evaluator {
	l := policy.CarriedLoader{}
	for _, p := range c[0].profile.Policies {
		l[p.Address] = p.Policy
	}
	return policy.NewEvaluator(l)
}

// mergedBinding is a binding with the values of all profiles of a chain.
type mergedBinding struct {
	binding      document.Binding // without Parameters
	resolvedFrom string
	// policyID and policyTitle are set if the binding was resolved before.
	policyID, policyTitle string
	partial               bool
	filled                []policy.Filled
}

func (c chain) merge() ([]mergedBinding, error) {
	var (
		merged []mergedBinding
		errs   []error
	)
	for n, p := range c {
		for _, b := range p.profile.Bindings {
			filled := filledIn(b, p.profile.Sealed != nil)
			if n == 0 {
				merged = append(merged, mergedBinding{
					document.Binding{Source: b.Source, ID: b.ID, Policy: b.Policy, Metadata: maps.Clone(b.Metadata)},
					b.ResolvedFrom, b.PolicyID, b.PolicyTitle, b.Partial, filled,
				})
				continue
			}
			i := slices.IndexFunc(merged, func(m mergedBinding) bool { return m.binding.ID == b.ID })
			if i < 0 || !merged[i].partial {
				errs = append(errs, b.Source.Errorf("id", "there is no such binding with resolved: false in %s", c[0].name))
				continue
			}
			m := &merged[i]
			if b.Policy != m.binding.Policy || b.ResolvedFrom != m.resolvedFrom {
				errs = append(errs, b.Source.Errorf("policy", "is not that of the binding in %s", c[0].name))
				continue
			}
			m.filled = append(m.filled, filled...)
			for _, name := range slices.Sorted(maps.Keys(b.Metadata)) {
				if _, ok := m.binding.Metadata[name]; ok {
					errs = append(errs, b.Source.Errorf(diag.Join("metadata", name), "is given already in an earlier profile"))
					continue
				}
				if m.binding.Metadata == nil {
					m.binding.Metadata = map[string]any{}
				}
				m.binding.Metadata[name] = b.Metadata[name]
			}
		}
	}
	return merged, errors.Join(errs...)
}

// filledIn returns the values of a binding in a profile. Secrets that are still
// encrypted become stand-ins.
func filledIn(b document.ProfileBinding, sealed bool) []policy.Filled {
	var r []policy.Filled
	for _, name := range slices.Sorted(maps.Keys(b.Parameters)) {
		r = append(r, policy.Filled{Name: name, Value: b.Parameters[name], Source: b.Source, Field: diag.Join("parameters", name)})
	}
	for i, s := range b.Secrets {
		f := policy.Filled{
			Name: s.Name, Value: s.Value, Secret: true, StandIn: sealed,
			Source: b.Source, Field: fmt.Sprintf("secrets[%d].%s", i, document.SecretField),
		}
		if sealed {
			f.Value = document.HiddenSecret
		}
		r = append(r, f)
	}
	return r
}

// evaluate resolves the bindings. partial says what is required of those that
// are partial; the others must have every parameter, so that one that was
// removed is not replaced by a default.
func (c chain) evaluate(ctx context.Context, merged []mergedBinding, partial policy.Require) ([]*ResolvedBinding, error) {
	evaluator := c.evaluator()
	var (
		resolved []*ResolvedBinding
		errs     []error
	)
	for _, m := range merged {
		require := policy.RequireAll
		if m.partial {
			require = partial
		}
		r, err := evaluator.EvaluateFilled(ctx, m.binding, m.filled, require)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r.ResolvedFrom = m.resolvedFrom
		if m.policyID != "" {
			r.PolicyID, r.PolicyTitle = m.policyID, m.policyTitle
		}
		resolved = append(resolved, r)
	}
	if err := errors.Join(append(errs, render.CheckNames(resolved))...); err != nil {
		return nil, err
	}
	return resolved, nil
}

// open decrypts the secrets of a sealed profile.
func (p linkedProfile) open(keys sopsfile.PrivateKeys) error {
	plain, err := sopsfile.Decrypt(p.data, p.profile.Sealed, keys)
	if err != nil {
		return &diag.Error{File: p.name, Reason: err.Error()}
	}
	opened, err := document.ReadProfile(p.name, plain)
	if err != nil {
		return err
	}
	// Only the values are taken over: the lines in opened are not those of the file.
	for i, b := range opened.Bindings {
		for j, s := range b.Secrets {
			p.profile.Bindings[i].Secrets[j].Value = s.Value
		}
	}
	p.profile.Sealed = nil
	return nil
}
