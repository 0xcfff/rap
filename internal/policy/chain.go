package policy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// variable is an open variable with its default, which can depend on the
// binding's ID only.
type variable struct {
	Variable
	fallback *value // nil if required
}

func (v *variable) public() Variable {
	r := v.Variable
	r.Required = v.fallback == nil
	if !r.Required {
		r.Default = v.fallback.plain()
	}
	return r
}

// withID returns v with the binding's ID in its default.
func (v *variable) withID(id *value) *variable {
	if v.fallback == nil {
		return v
	}
	r := *v
	r.fallback = v.fallback.substitute(func(string) *value { return id })
	return &r
}

// level is the state after some policies of a chain, seen from the next one.
type level struct {
	core *corePolicy
	// params are the parameters of the core policy, in terms of vars.
	params map[string]*value
	vars   map[string]*variable
	// closed says for variables of earlier levels why they cannot be set.
	closed map[string]string
	// unused are the variables that the last policy declares and never uses.
	unused []error
	// allUnused are those of the whole chain.
	allUnused []error
	// policies are those of the chain, starting with the given one. It is set
	// when the chain is complete, and empty for a core policy.
	policies []*Loaded
}

// name returns the ID and the title of the policy at the start of the chain.
func (l *level) name() (id, title string) {
	if len(l.policies) == 0 {
		return l.core.name, ""
	}
	return l.policies[0].Policy.ID, l.policies[0].Policy.Title
}

// missing says why there is no open variable called name.
func (l *level) missing(name string) string {
	if reason, ok := l.closed[name]; ok {
		return reason + " and cannot be changed"
	}
	if len(l.vars) == 0 {
		return "unknown variable; the policy has no open variables"
	}
	return "unknown variable; the open ones are " + strings.Join(slices.Sorted(maps.Keys(l.vars)), ", ")
}

// fill returns the parameters after replacing variables with values.
func (l *level) fill(values map[string]*value) map[string]*value {
	r := make(map[string]*value, len(l.params))
	for name, p := range l.params {
		r[name] = p.substitute(func(n string) *value { return values[n] })
	}
	return r
}

// load follows ref to its core policy. at is where ref is written; from is the
// file. The result starts with the given policy.
func (e *Evaluator) load(ctx context.Context, ref string, at origin, from Address) (chain []string, policies []*Loaded, core *corePolicy, err error) {
	for {
		if ref == "" {
			return nil, nil, nil, at.errorf("required")
		}
		chain = append(chain, ref)
		if IsCore(ref) {
			core, err := findCore(ref)
			if err != nil {
				return nil, nil, nil, at.wrap(err)
			}
			if core.anyName && len(policies) > 0 {
				return nil, nil, nil, at.errorf("%s cannot be extended", ref)
			}
			return chain, policies, core, nil
		}
		p, err := e.loader.Load(ctx, ref, from)
		if err != nil {
			if d := (*diag.Error)(nil); errors.As(err, &d) {
				return nil, nil, nil, err // a problem inside the policy
			}
			return nil, nil, nil, at.wrap(err)
		}
		for i, seen := range policies {
			if seen.Address == p.Address {
				var names []string
				for _, l := range append(policies[i:], p) {
					names = append(names, l.Address.String())
				}
				return nil, nil, nil, at.errorf("cycle: %s", strings.Join(names, " -> "))
			}
		}
		for _, extending := range policies {
			if extending.Policy.ID == p.Policy.ID {
				return nil, nil, nil, extending.Policy.Source.Errorf("id", "is also the ID of %s, which this policy extends", diag.Printable(p.Address.String()))
			}
		}
		policies = append(policies, p)
		ref, at, from = p.Policy.Extends, origin{p.Policy.Source, "extends"}, p.Address
	}
}

// Load loads the policy that ref names, which is not a core policy, and none of
// those it extends. from is the file that contains ref.
func (e *Evaluator) Load(ctx context.Context, ref string, from Address) (*Loaded, error) {
	return e.loader.Load(ctx, ref, from)
}

// Follow loads the chain of a policy and evaluates nothing. ref is relative to
// the current folder. Chain does the same for a binding.
func (e *Evaluator) Follow(ctx context.Context, ref string) error {
	_, _, _, err := e.load(ctx, ref, origin{source: diag.Source{File: ref}}, Address{})
	return err
}

// String returns the address as in a reference.
func (a Address) String() string {
	if a.Repository == "" {
		return a.Path
	}
	return fmt.Sprintf("%s//%s@%s", a.Repository, a.Path, a.Commit)
}

// open evaluates the chain of ref.
func (e *Evaluator) open(ctx context.Context, ref string, at origin, from Address) ([]string, *level, error) {
	chain, policies, core, err := e.load(ctx, ref, at, from)
	if err != nil {
		return nil, nil, err
	}
	l := core.level()
	for _, p := range slices.Backward(policies) {
		unused := l.allUnused
		if l, err = l.extend(p.Policy); err != nil {
			return nil, nil, err
		}
		l.allUnused = append(unused, l.unused...)
	}
	l.policies = policies
	return chain, l, nil
}

// extend applies a policy to its parent l.
func (l *level) extend(p *document.Policy) (*level, error) {
	var errs []error
	fail := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	params := origin{p.Source, "parameters"}
	exprs := &expressions{parent: l, used: map[string]origin{}, passed: map[string]origin{}}

	set := map[string]*value{}
	for _, name := range slices.Sorted(maps.Keys(p.Parameters)) {
		at := params.key(name)
		if l.vars[name] == nil {
			fail(params.nameErrorf(name, "%s", l.missing(name)))
			continue
		}
		v, err := newValue(at, p.Parameters[name], exprs.parse)
		if err != nil {
			fail(err)
			continue
		}
		set[name] = v
	}

	next := &level{core: l.core, vars: map[string]*variable{}, closed: maps.Clone(l.closed)}
	exprs.inDefault = true
	for _, name := range slices.Sorted(maps.Keys(p.Vars)) {
		v, err := declare(origin{p.Source, "vars"}.key(name), name, p.Vars[name], exprs)
		fail(err)
		next.vars[name] = v
	}
	for _, name := range slices.Sorted(maps.Keys(p.Vars)) {
		if _, ok := exprs.used[name]; !ok {
			next.unused = append(next.unused, origin{p.Source, "vars"}.key(name).errorf("is declared but used nowhere: a value for it has no effect"))
		}
	}
	for name := range exprs.used {
		if next.vars[name] == nil {
			next.vars[name] = &variable{Variable: Variable{Name: name, Type: document.String}}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(exprs.passed)) {
		if next.vars[name] != nil {
			fail(exprs.passed[name].errorf("%q is both a new variable and passed on with var; use one of them", name))
			continue
		}
		passed := *l.vars[name]
		next.vars[name] = &passed
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	for _, name := range slices.Sorted(maps.Keys(l.vars)) {
		parent, v := l.vars[name], set[name]
		if v == nil {
			if parent.fallback == nil {
				fail(params.key(name).errorf("required by the parent policy: set it or pass it on with {{ var %q }}", name))
				continue
			}
			set[name] = parent.fallback
			next.closed[name] = "is sealed by " + p.Source.File
			continue
		}
		next.closed[name] = "is fixed by " + p.Source.File
		if err := firstError(v.checkTexts(next.vars), v.checkType(parent.Type, next.vars)); err != nil {
			fail(err)
			continue
		}
		if !parent.Secret {
			continue
		}
		// Whatever feeds a secret is secret.
		if !v.hasReferences() {
			fail(v.errorf("is secret: a policy cannot contain its value"))
		}
		v.references(func(r *value) { next.vars[r.name].Secret = true })
	}
	// Only now is it known which variables are secret, passed on ones included.
	for _, name := range slices.Sorted(maps.Keys(next.vars)) {
		if v := next.vars[name]; v.Secret && v.fallback != nil && !v.fallback.builtin {
			fail(v.fallback.errorf("is the default of a secret: a policy cannot contain its value"))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	// A secret variable makes everything that it feeds secret.
	for name, v := range set {
		if l.vars[name].Secret || v.isSecret(next.vars) {
			marked := *v
			marked.secret = true
			set[name] = &marked
		}
	}
	if err := l.checkSize(set); err != nil {
		return nil, params.wrap(err)
	}
	next.params = l.fill(set)
	return next, nil
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// declare reads an entry of vars. It returns a variable also with an error, so
// that its uses are not reported as well.
func declare(at origin, name string, d document.Var, exprs *expressions) (*variable, error) {
	v := &variable{Variable: Variable{Name: name, Type: d.Type, Secret: d.Secret}}
	if v.Type == "" {
		v.Type = document.String
	}
	if !d.HasDefault {
		return v, nil
	}
	fallback, err := newValue(at.key("default"), d.Default, exprs.parse)
	if err != nil {
		return v, err
	}
	fallback = fallback.withWritten(false)
	if fallback.isSecret(nil) { // from the parent's default
		v.Secret = true
	}
	if t := fallback.typeOf(nil); d.Type == "" && t != "" {
		v.Type = t
	}
	if err := fallback.checkType(v.Type, nil); err != nil {
		return v, err
	}
	v.fallback = fallback
	return v, nil
}
