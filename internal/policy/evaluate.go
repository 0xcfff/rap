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
	d := &Description{Chain: chain}
	if l.core.anyName {
		params, _, err := anyNames(at, set, nil)
		if err != nil {
			return nil, err
		}
		d.Fixed = parameters(params, nil)
		return d, nil
	}

	given := map[string]*value{}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(set)) {
		v, err := l.given(at.key(name), name, set[name])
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

	maps.DeleteFunc(params, func(_ string, v *value) bool { return v.kind == reference && v.name != idName })
	d.Fixed = parameters(params, l.vars)
	return d, nil
}

// given reads a value of Describe's set.
func (l *level) given(at origin, name string, raw any) (*value, error) {
	open := l.vars[name]
	if open == nil {
		return nil, at.errorf("%s", l.missing(name))
	}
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

// Evaluate resolves a binding. It checks everything, including the values, except
// for what p gives as a StandIn. It
// reads no pointer if it finds a problem without that.
func (e *Evaluator) Evaluate(ctx context.Context, b document.Binding, p Pointers) (*ResolvedBinding, error) {
	_, l, err := e.open(ctx, b.Policy, origin{b.Source, "policy"}, Address{Path: b.Source.File})
	if err != nil {
		return nil, err
	}
	r := &ResolvedBinding{
		Source: b.Source, ID: b.ID, ResolvedFrom: b.Policy, Policy: l.core.name, Metadata: b.Metadata,
	}
	at := origin{b.Source, "parameters"}
	if l.core.anyName {
		params, pointers, err := anyNames(at, b.Parameters, p)
		if err == nil {
			err = readPointers(ctx, b, p, pointers, params)
		}
		if err != nil {
			return nil, err
		}
		r.Parameters = parameters(params, nil)
		return r, nil
	}

	values := map[string]*value{}
	pointers := map[string]Variable{}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(b.Parameters)) {
		at, open := at.key(name), l.vars[name]
		if open == nil {
			errs = append(errs, at.errorf("%s", l.missing(name)))
			continue
		}
		v, isPointer, err := bound(at, b.Parameters[name], p)
		switch {
		case err != nil:
		case isPointer && (open.Type == document.List || open.Type == document.Object):
			err = at.errorf("must be %s: a pointer cannot give one", withArticle(open.Type))
		case isPointer:
			pointers[name] = open.Variable
		case open.Secret:
			err = at.errorf("is secret: use a pointer such as env://NAME, not the value itself")
		default:
			err = v.checkType(open.Type, nil)
		}
		if err != nil {
			errs = append(errs, err)
		}
		values[name] = v
	}
	for _, name := range slices.Sorted(maps.Keys(l.vars)) {
		if _, ok := b.Parameters[name]; ok {
			continue
		}
		switch v := l.vars[name]; {
		case v.fallback != nil:
			values[name] = v.fallback
		case b.Partial:
			r.Open = append(r.Open, v.public())
		default:
			errs = append(errs, at.key(name).errorf("required, but has no value"))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if err := readPointers(ctx, b, p, pointers, values); err != nil {
		return nil, err
	}

	// The ID comes last: defaults can contain it.
	params := l.fill(values)
	id := &value{origin: origin{b.Source, "id"}, scalar: b.ID}
	for name, v := range params {
		params[name] = v.substitute(func(n string) *value {
			if n == idName {
				return id
			}
			return nil
		})
	}
	if err := l.core.check(params); err != nil {
		return nil, err
	}
	maps.DeleteFunc(params, func(_ string, v *value) bool { return v.hasReferences() })
	r.Parameters = parameters(params, l.vars)
	return r, nil
}

// anyNames reads the parameters of core.render.secrets. p can be nil: then
// nothing is a pointer.
func anyNames(at origin, raw map[string]any, p Pointers) (map[string]*value, map[string]Variable, error) {
	params := map[string]*value{}
	pointers := map[string]Variable{}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(raw)) {
		at := at.key(name)
		v, isPointer, err := bound(at, raw[name], p)
		if err == nil && raw[name] == nil {
			err = at.errorf("must have a value, not null")
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if isPointer {
			pointers[name] = Variable{Name: name, Type: document.String, Secret: true}
		}
		v.secret = true
		params[name] = v
	}
	return params, pointers, errors.Join(errs...)
}

// bound reads a value of a binding. Strings in it are never expressions.
func bound(at origin, raw any, p Pointers) (v *value, isPointer bool, err error) {
	v, err = newValue(at, raw, nil)
	if err != nil || p == nil {
		return v, false, err
	}
	if s, ok := raw.(string); ok {
		return v, p.IsPointer(s), nil
	}
	return v, false, nestedPointer(v, p)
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

// readPointers replaces the pointers in values with what they point to.
func readPointers(ctx context.Context, b document.Binding, p Pointers, pointers map[string]Variable, values map[string]*value) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(pointers)) {
		pointer, open := values[name], pointers[name]
		text := pointer.scalar.(string)
		raw, err := p.Value(ctx, Pointer{
			Text: text, File: b.Source.File, Binding: b.ID, Name: name, Type: open.Type, Secret: open.Secret,
		})
		if s, ok := raw.(StandIn); ok && err == nil {
			values[name] = &value{origin: pointer.origin, scalar: s.Value, secret: open.Secret, pointer: text, standIn: true}
			continue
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
		v := &value{origin: pointer.origin, scalar: raw, secret: open.Secret, pointer: text}
		if err := v.checkType(open.Type, nil); err != nil {
			errs = append(errs, err)
			continue
		}
		values[name] = v
	}
	return errors.Join(errs...)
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

// parameters lists values by name.
func parameters(values map[string]*value, vars map[string]*variable) []Parameter {
	var r []Parameter
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		r = append(r, Parameter{Name: name, Value: v.plain(), Secret: v.isSecret(vars), Pointer: v.pointer, StandIn: v.standIn})
	}
	return r
}
