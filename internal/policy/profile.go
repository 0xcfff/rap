package policy

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// CarriedLoader serves the policies carried in a profile, by address. It finds
// nothing else, so a profile cannot name a file on this machine.
type CarriedLoader map[string]*document.Policy

func (l CarriedLoader) Load(_ context.Context, ref string, _ Address) (*Loaded, error) {
	p := l[ref]
	if p == nil {
		return nil, errors.New("not among the policies that the profile carries")
	}
	return &Loaded{Address: Address{Path: ref}, Policy: p}, nil
}

// Filled is a variable with the value it was given. The value is a literal: it
// is neither a pointer nor an expression, whatever it looks like.
type Filled struct {
	Name   string
	Value  any
	Secret bool
	// StandIn is set if Value was not read; see the type StandIn.
	StandIn bool
	// Read is the text that a pointer gave, such as "1.50" for the number 1.5. It
	// is only set by Fill.
	Read   string
	Source diag.Source
	Field  string // where the value is, for errors
}

// Chain loads the policies that a binding needs, starting with its own. It is
// empty for a core policy.
func (e *Evaluator) Chain(ctx context.Context, b document.Binding) ([]*Loaded, error) {
	_, policies, _, err := e.load(ctx, b.Policy, origin{b.Source, "policy"}, Address{Path: b.Base})
	return policies, err
}

// Fill returns the values that a binding gives to the open variables of its
// policy, sorted by name, and reads its pointers. Unlike Evaluate it does not
// look at the variables that the binding leaves out.
func (e *Evaluator) Fill(ctx context.Context, b document.Binding, p Pointers) ([]Filled, error) {
	_, l, err := e.open(ctx, b.Policy, origin{b.Source, "policy"}, Address{Path: b.Base})
	if err != nil {
		return nil, err
	}
	values, err := l.bind(b, p)
	if err != nil {
		return nil, err
	}
	if err := readPointers(ctx, b, p, values, func(name string) Variable {
		if l.core.anyName {
			return Variable{Type: document.String, Secret: true}
		}
		return l.vars[name].Variable
	}); err != nil {
		return nil, err
	}
	var r []Filled
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		r = append(r, Filled{
			Name: name, Value: v.plain(), Secret: l.core.anyName || l.vars[name].Secret, StandIn: v.standIn, Read: v.read,
			Source: v.source, Field: v.field,
		})
	}
	return r, nil
}

// bind checks the values of a binding, without reading pointers.
func (l *level) bind(b document.Binding, p Pointers) (map[string]*value, error) {
	at := origin{b.Source, "parameters"}
	if l.core.anyName {
		return anyNames(at, b.Parameters, p)
	}
	values := map[string]*value{}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(b.Parameters)) {
		open := l.vars[name]
		if open == nil {
			errs = append(errs, at.nameErrorf(name, "%s", l.missing(name)))
			continue
		}
		at := at.key(name)
		v, err := bound(at, b.Parameters[name], p)
		switch {
		case err != nil:
		case v.pointer && (open.Type == document.List || open.Type == document.Object):
			err = at.errorf("must be %s: a pointer cannot give one", withArticle(open.Type))
		case v.pointer:
		case v.given && !open.Secret:
			err = at.errorf("is not secret in the policy, so a profile and a template would show the secret: give the value without rap.Secret if everyone may read it")
		case v.given:
			err = v.checkType(open.Type, nil)
		case open.Secret:
			reason := "is secret: use a pointer such as env://NAME, not the value itself"
			if b.Source.InCode {
				reason = "is secret: use rap.Secret, or a pointer such as env://NAME, not the value itself"
			}
			if s, ok := v.scalar.(string); ok {
				if hint := p.NoResolver(s); hint != "" {
					reason += "; if it is a pointer, " + hint
				}
			}
			err = at.errorf("%s", reason)
		default:
			err = v.checkType(open.Type, nil)
		}
		if err != nil {
			errs = append(errs, err)
		}
		values[name] = v
	}
	return values, errors.Join(errs...)
}

// Require says what EvaluateFilled does with a variable that was not filled.
type Require int

const (
	// RequireAll makes it an error, also if the variable has a default. It is for
	// a complete binding: there a parameter that the core policy does not call
	// secret is one if a secret went into it.
	RequireAll Require = iota
	// RequireNoDefault takes the default, or fails without one.
	RequireNoDefault
	// RequireNothing reports it in Open if it has no default.
	RequireNothing
)

// EvaluateFilled resolves a binding whose values were read before, from one or
// several files. It checks them like Evaluate. Source, ID, ResolvedFrom and
// Metadata of the result are those of b.
func (e *Evaluator) EvaluateFilled(ctx context.Context, b document.Binding, filled []Filled, r Require) (*ResolvedBinding, error) {
	_, l, err := e.open(ctx, b.Policy, origin{b.Source, "policy"}, Address{Path: b.Base})
	if err != nil {
		return nil, err
	}
	result := &ResolvedBinding{Source: b.Source, ID: b.ID, ResolvedFrom: b.Policy, Policy: l.core.name, Metadata: b.Metadata}
	result.PolicyID, result.PolicyTitle = l.name()
	result.findings.unused, result.findings.policies = l.allUnused, l.policies
	values := map[string]*value{}
	var errs []error
	for _, f := range filled {
		at := origin{f.Source, f.Field}
		if values[f.Name] != nil {
			errs = append(errs, at.errorf("%s was already filled in %s and cannot be changed", shown(f.Name), values[f.Name].source.File))
			continue
		}
		v, err := newValue(at, f.Value, nil)
		if err != nil {
			return nil, err
		}
		v.secret, v.standIn = f.Secret, f.StandIn
		values[f.Name] = v
		switch open := l.vars[f.Name]; {
		case l.core.anyName && !f.Secret, open != nil && open.Secret && !f.Secret:
			errs = append(errs, at.errorf("is secret, but not among the secrets"))
		case open != nil && !open.Secret && f.Secret && r != RequireAll:
			// Nobody who completes the profile could see it, such as a host.
			errs = append(errs, at.errorf("%s is not secret in the policy, so it must be among the parameters, where everyone can check it", shown(f.Name)))
		case l.core.anyName && f.Value == nil && !f.StandIn:
			errs = append(errs, at.errorf("must have a value, not null"))
		case l.core.anyName:
		case open == nil:
			errs = append(errs, at.errorf("%s: %s", shown(f.Name), l.missing(f.Name)))
		case !f.StandIn:
			if err := v.checkType(open.Type, nil); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if l.core.anyName {
		result.Parameters = parameters(values, nil)
		result.findings.isEmpty = len(values) == 0 && r != RequireNothing
		return result, errors.Join(errs...)
	}
	given := maps.Clone(values)
	for _, name := range slices.Sorted(maps.Keys(l.vars)) {
		v := l.vars[name]
		switch {
		case values[name] != nil:
		case v.fallback != nil && r != RequireAll:
			values[name] = v.fallback
		case r == RequireNothing:
			result.Open = append(result.Open, v.public())
		default:
			errs = append(errs, origin{b.Source, "parameters"}.key(name).errorf("required, but has no value"))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	id := &value{origin: origin{b.Source, "id"}, scalar: b.ID}
	params, err := l.finish(values, id)
	if err != nil {
		return nil, err
	}
	result.findings.requests = l.requests(params)
	result.Parameters = l.known(params)
	if r == RequireNothing { // somebody can still replace the defaults
		if params, err = l.finish(given, id); err != nil {
			return nil, err
		}
		result.findings.requests = l.requests(params)
	}
	return result, nil
}

// shown returns a name for a message, or a note if it does not look like one.
func shown(name string) string {
	if !diag.IsName(name) {
		return "this name"
	}
	return name
}

// finish puts the values and the binding's ID into the parameters of the core
// policy and checks them. Some can still be open.
func (l *level) finish(values map[string]*value, id *value) (map[string]*value, error) {
	params, err := l.put(values, id)
	if err != nil {
		return nil, err
	}
	if err := l.core.check(params); err != nil {
		return nil, err
	}
	l.core.complete(params)
	return params, nil
}

// put is finish without the checks and the defaults inside the parameters.
func (l *level) put(values map[string]*value, id *value) (map[string]*value, error) {
	if err := l.checkSize(values); err != nil {
		return nil, id.wrap(err)
	}
	// The ID comes last: defaults can contain it.
	params := l.fill(values)
	for name, v := range params {
		params[name] = v.substitute(func(n string) *value {
			if n == idName {
				return id
			}
			return nil
		})
	}
	return params, nil
}
