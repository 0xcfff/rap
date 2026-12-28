package policy

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"strconv"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// setFlag is what errors about the values given to Describe call their file.
const setFlag = "--set"

// Describe reports what the policy ref needs. ref is relative to the current
// folder. set fills variables as a binding would, but may set secrets. A
// string in it is converted for a number or boolean variable.
func (e *Evaluator) Describe(ctx context.Context, ref string, set map[string]any) (*Description, error) {
	chain, l, err := e.open(ctx, ref, origin{source: diag.Source{File: ref}}, Address{})
	if err != nil {
		return nil, err
	}
	at := origin{source: diag.Source{File: setFlag}}
	d := &Description{Reference: ref, Chain: chain, Unused: l.unused}
	d.ID, d.Title = l.name()
	d.findings.unused, d.findings.policies = l.allUnused, l.policies
	if l.core.anyName {
		params, err := anyNames(at, set, nil)
		if err != nil {
			return nil, err
		}
		d.Fixed = parameters(params, nil)
		return d, nil
	}

	given := map[string]*value{}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(set)) {
		v, err := l.given(at, name, set[name])
		if err != nil {
			errs = append(errs, err)
			continue
		}
		given[name] = v
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	params := l.fill(given)

	// Check the defaults too, as they would be used.
	withDefaults := maps.Clone(given)
	for _, name := range slices.Sorted(maps.Keys(l.vars)) {
		if given[name] != nil {
			continue
		}
		v := l.vars[name]
		d.Open = append(d.Open, v.public())
		if v.fallback != nil {
			withDefaults[name] = v.fallback
		}
	}
	if err := l.core.check(l.fill(withDefaults)); err != nil {
		return nil, err
	}

	l.core.complete(params)
	maps.DeleteFunc(params, isItself)
	d.Fixed = parameters(params, l.vars)
	return d, nil
}

// given reads a value of Describe's set, which is at.
func (l *level) given(at origin, name string, raw any) (*value, error) {
	open := l.vars[name]
	if open == nil {
		return nil, at.nameErrorf(name, "%s", l.missing(name))
	}
	at = at.key(name)
	if s, ok := raw.(string); ok {
		converted, err := convert(s, open.Type)
		if err != nil {
			return nil, at.wrap(err)
		}
		raw = converted
	}
	v, err := newValue(at, raw, nil)
	if err != nil {
		return nil, err
	}
	v.secret = open.Secret
	return v, v.checkType(open.Type, nil)
}

// Evaluate resolves a binding. It checks everything, including the values,
// except for what p gives as a StandIn. It reads no pointer if it finds a
// problem without that.
func (e *Evaluator) Evaluate(ctx context.Context, b document.Binding, p Pointers) (*ResolvedBinding, error) {
	_, l, err := e.open(ctx, b.Policy, origin{b.Source, "policy"}, Address{Path: b.Base})
	if err != nil {
		return nil, err
	}
	r := &ResolvedBinding{
		Source: b.Source, ID: b.ID, ResolvedFrom: b.Policy, Policy: l.core.name, Metadata: b.Metadata,
	}
	r.PolicyID, r.PolicyTitle = l.name()
	r.findings.unused, r.findings.policies = l.allUnused, l.policies
	values, err := l.bind(b, p)
	if l.core.anyName {
		if err == nil {
			err = readPointers(ctx, b, p, values, func(string) Variable { return Variable{Type: document.String, Secret: true} })
		}
		if err != nil {
			return nil, err
		}
		r.Parameters = parameters(values, nil)
		r.findings.isEmpty = len(values) == 0 && !b.Partial
		return r, nil
	}

	id := &value{origin: origin{b.Source, "id"}, scalar: b.ID}
	at := origin{b.Source, "parameters"}
	errs := []error{err}
	for _, name := range slices.Sorted(maps.Keys(l.vars)) {
		if _, ok := b.Parameters[name]; ok {
			continue
		}
		v := l.vars[name]
		if b.Partial {
			r.Open = append(r.Open, v.withID(id).public())
		}
		switch {
		case v.fallback != nil:
			values[name] = v.fallback
		case !b.Partial:
			errs = append(errs, at.key(name).errorf("required, but has no value"))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if err := readPointers(ctx, b, p, values, func(name string) Variable { return l.vars[name].Variable }); err != nil {
		return nil, err
	}

	params, err := l.finish(values, id)
	if err != nil {
		return nil, err
	}
	r.findings.requests = l.requests(params)
	r.Parameters = l.known(params)
	if len(r.Open) == 0 {
		return r, nil
	}
	// Without the defaults, which somebody can still replace.
	for _, v := range r.Open {
		delete(values, v.Name)
	}
	if params, err = l.finish(values, id); err != nil {
		return nil, err
	}
	r.findings.requests = l.requests(params)
	maps.DeleteFunc(params, isItself)
	r.Fixed = parameters(params, l.vars)
	return r, nil
}

// anyNames reads the parameters of core.render.secrets. p can be nil: then
// nothing is a pointer.
func anyNames(at origin, raw map[string]any, p Pointers) (map[string]*value, error) {
	params := map[string]*value{}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(raw)) {
		at := at.key(name)
		v, err := bound(at, raw[name], p)
		if err == nil && v.kind == scalar && v.scalar == nil {
			err = at.errorf("must have a value, not null")
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		v.secret = true
		params[name] = v
	}
	return params, errors.Join(errs...)
}

// bound reads a value of a binding. Strings in it are never expressions.
func bound(at origin, raw any, p Pointers) (*value, error) {
	if s, ok := raw.(document.SecretValue); ok {
		plain, err := s.Reveal()
		if err != nil {
			return nil, at.errorf("%v", err)
		}
		v, err := newValue(at, plain, nil)
		if err == nil {
			v.given, v.secret = true, true
		}
		return v, err
	}
	v, err := newValue(at, raw, nil)
	if err != nil || p == nil {
		return v, err
	}
	if s, ok := raw.(string); ok {
		v.pointer = p.IsPointer(s)
		return v, nil
	}
	return v, nestedPointer(v, p)
}

func nestedPointer(v *value, p Pointers) error {
	for _, c := range v.children() {
		if s, ok := c.scalar.(string); ok && p.IsPointer(s) {
			return c.errorf("a pointer must be the whole value of a parameter")
		}
		if err := nestedPointer(c, p); err != nil {
			return err
		}
	}
	return nil
}

// readPointers replaces the pointers in values with what they point to, and
// secrets given in code with stand-ins if p does not read secrets. variable gives the type and secrecy that a name asks for.
func readPointers(ctx context.Context, b document.Binding, p Pointers, values map[string]*value, variable func(name string) Variable) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(values)) {
		pointer := values[name]
		if !pointer.pointer && !pointer.given {
			continue
		}
		open := variable(name)
		text, _ := pointer.scalar.(string)
		if pointer.given {
			text = ""
		}
		raw, err := p.Value(ctx, Pointer{
			Text: text, File: b.Base, Binding: b.ID, Name: name, Type: open.Type, Secret: open.Secret, Given: pointer.givenValue(),
		})
		if s, ok := raw.(StandIn); ok && err == nil {
			values[name] = &value{origin: pointer.origin, scalar: s.Value, secret: open.Secret, standIn: true}
			continue
		}
		if pointer.given && err == nil {
			continue // it is the value already
		}
		if err == nil {
			if s, ok := raw.(string); ok {
				raw, err = convert(s, open.Type)
			}
		}
		if err != nil {
			errs = append(errs, pointer.wrap(err))
			continue
		}
		v := &value{origin: pointer.origin, scalar: raw, secret: open.Secret}
		if err := v.checkType(open.Type, nil); err != nil {
			errs = append(errs, err)
			continue
		}
		values[name] = v
	}
	return errors.Join(errs...)
}

// givenValue returns the secret that was given in code.
func (v *value) givenValue() *Given {
	if !v.given {
		return nil
	}
	return &Given{v.plain()}
}

// convert reads a number or boolean from a string. The error does not contain
// the string.
func convert(s string, t document.Type) (any, error) {
	switch t {
	case document.Number:
		if n, err := strconv.Atoi(s); err == nil {
			return n, nil
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
			return f, nil
		}
		return nil, errors.New("the value is not a number")
	case document.Boolean:
		switch s {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return nil, errors.New("the value is not a boolean: true or false")
	}
	return s, nil
}

// isItself reports whether the parameter name is just the open variable of the
// same name, so that showing it would say nothing.
func isItself(name string, v *value) bool { return v.kind == reference && v.name == name }

// known lists the parameters that depend on no open variable.
func (l *level) known(params map[string]*value) []Parameter {
	maps.DeleteFunc(params, func(_ string, v *value) bool { return v.hasReferences() })
	return parameters(params, l.vars)
}

// parameters lists values by name.
func parameters(values map[string]*value, vars map[string]*variable) []Parameter {
	var r []Parameter
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		p := Parameter{Name: name, Value: v.plain(), Secret: v.isSecret(vars), StandIn: v.standIn}
		p.Expression = p.Secret && v.isExpression()
		r = append(r, p)
	}
	return r
}
