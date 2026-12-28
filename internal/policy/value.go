package policy

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// idName is the name of the binding's ID in expressions. No variable can have
// it.
const idName = "id"

// origin is the place in a file where a value was written. Values keep it
// through the chain, so a check at the end can point to the right file.
type origin struct {
	source diag.Source
	field  string
}

func (o origin) errorf(format string, args ...any) error {
	return o.source.Errorf(o.field, format, args...)
}

// nameErrorf reports a problem with the name of a field in o.
func (o origin) nameErrorf(name, format string, args ...any) error {
	return o.source.NameErrorf(o.field, name, format, args...)
}

func (o origin) key(name string) origin {
	return origin{o.source, diag.Join(o.field, name)}
}

func (o origin) index(i int) origin {
	return origin{o.source, fmt.Sprintf("%s[%d]", o.field, i)}
}

// wrap reports err at o and keeps it available to errors.Is.
func (o origin) wrap(err error) error {
	return &causedError{o.errorf("%v", err), err}
}

type causedError struct {
	error       // the *diag.Error
	cause error // already part of the message
}

func (e *causedError) Unwrap() []error { return []error{e.error, e.cause} }

type kind int

const (
	scalar    kind = iota
	reference      // to a variable or the binding's ID
	text           // of several parts, at least one of them a reference
	array
	object
)

// value is a value that may still depend on variables. Values are not changed
// after they were built.
type value struct {
	origin
	kind    kind
	scalar  any               // string, bool, number or nil
	name    string            // reference
	items   []*value          // array; the parts of a text
	fields  map[string]*value // object
	secret  bool
	pointer bool   // the text is a pointer that was not read yet
	given   bool   // a document.SecretValue that Pointers was not asked about yet
	standIn bool   // made from a StandIn, so what it is says nothing
	read    string // the text behind a pointer, before it was converted
	builtin bool   // the default of a core policy, unchanged
	// isDefault is set for the default of a variable, as a whole.
	isDefault bool
	// written is set for what stands under parameters in a policy. Defaults and
	// values from bindings, pointers and --set do not have it, and a text or list
	// only if all its parts do.
	written bool
	// fills are the parts of a scalar that variables gave. It is empty if one
	// variable is the whole value.
	fills []fill
}

// newValue converts a plain Go value. parse, if not nil, reads each string.
func newValue(o origin, v any, parse func(origin, string) (*value, error)) (*value, error) {
	switch v := v.(type) {
	case string:
		if parse != nil {
			return parse(o, v)
		}
	case []any:
		r := &value{origin: o, kind: array, written: parse != nil}
		for i, item := range v {
			c, err := newValue(o.index(i), item, parse)
			if err != nil {
				return nil, err
			}
			r.items = append(r.items, c)
		}
		return r, nil
	case map[string]any:
		r := &value{origin: o, kind: object, fields: map[string]*value{}, written: parse != nil}
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if parse != nil && strings.Contains(k, "{{") {
				return nil, o.errorf("an expression cannot be part of a key")
			}
			c, err := newValue(o.key(k), v[k], parse)
			if err != nil {
				return nil, err
			}
			r.fields[k] = c
		}
		return r, nil
	}
	return &value{origin: o, scalar: v, written: parse != nil}, nil
}

// withWritten returns v with another mark in all its parts.
func (v *value) withWritten(written bool) *value {
	r := *v
	r.written = written
	r.items, r.fields = nil, nil
	for _, c := range v.items {
		r.items = append(r.items, c.withWritten(written))
	}
	if v.kind == object {
		r.fields = map[string]*value{}
		for k, c := range v.fields {
			r.fields[k] = c.withWritten(written)
		}
	}
	return &r
}

// isExpression reports whether v is only what policies say: it depends on open
// variables, and no value is in it. It can be shown even if it is secret.
func (v *value) isExpression() bool { return v.hasReferences() && v.isWritten() }

func (v *value) isWritten() bool {
	if v.kind == reference {
		return true
	}
	return v.written && !slices.ContainsFunc(v.children(), func(c *value) bool { return !c.isWritten() })
}

// children are the values directly inside v, in a fixed order.
func (v *value) children() []*value {
	if v.kind != object {
		return v.items
	}
	var r []*value
	for _, k := range slices.Sorted(maps.Keys(v.fields)) {
		r = append(r, v.fields[k])
	}
	return r
}

// references calls f for every reference to a variable in v.
func (v *value) references(f func(*value)) {
	if v.kind == reference && v.name != idName {
		f(v)
	}
	for _, c := range v.children() {
		c.references(f)
	}
}

func (v *value) hasReferences() bool {
	found := false
	v.references(func(*value) { found = true })
	return found
}

// isOpen reports whether v itself is not known yet. A list or object is known
// even if something in it is open.
func (v *value) isOpen() bool { return v.kind == reference || v.kind == text }

// canCheck reports whether v itself is the value that will be used.
func (v *value) canCheck() bool { return !v.isOpen() && !v.standIn }

func (v *value) isSecret(vars map[string]*variable) bool {
	if v.secret || v.kind == reference && v.name != idName && vars[v.name].Secret {
		return true
	}
	return slices.ContainsFunc(v.children(), func(c *value) bool { return c.isSecret(vars) })
}

// substitute replaces the references for which get returns a value.
func (v *value) substitute(get func(name string) *value) *value {
	r := *v
	switch v.kind {
	case reference:
		found := get(v.name)
		if found == nil {
			return v
		}
		r = *found
		r.secret = r.secret || v.secret
	case array:
		r.items = nil
		for _, c := range v.items {
			r.items = append(r.items, c.substitute(get))
		}
	case object:
		r.fields = map[string]*value{}
		for k, c := range v.fields {
			r.fields[k] = c.substitute(get)
		}
	case text:
		var parts []*value
		for _, c := range v.items {
			part := c.substitute(get)
			if c.kind == reference {
				part = part.filling(c.name, c.origin)
			}
			parts = append(parts, part)
		}
		return joinText(&value{origin: v.origin, secret: v.secret, standIn: v.standIn, written: v.written}, parts)
	}
	return &r
}

// joinText makes a text of scalars, references and other texts. It becomes a
// scalar if nothing in it is open. from gives the other properties, to which
// those of the parts are added.
func joinText(from *value, parts []*value) *value {
	o := from.origin
	r := &value{origin: o, kind: text, secret: from.secret, standIn: from.standIn, written: from.written}
	var add func(parts []*value)
	add = func(parts []*value) {
		for _, p := range parts {
			r.secret = r.secret || p.secret
			r.standIn = r.standIn || p.standIn
			r.written = r.written && (p.written || p.kind == reference)
			last := len(r.items) - 1
			switch {
			case p.kind == text:
				add(p.items)
			case p.kind == reference:
				r.items = append(r.items, p)
			case last >= 0 && r.items[last].kind == scalar:
				before := r.items[last]
				fills := slices.Clip(before.fills)
				for _, f := range p.fills {
					f.at += len(before.scalar.(string))
					fills = append(fills, f)
				}
				r.items[last] = &value{origin: o, scalar: before.scalar.(string) + formatScalar(p.scalar), written: before.written && p.written, fills: fills}
			default:
				r.items = append(r.items, &value{origin: o, scalar: formatScalar(p.scalar), written: p.written, fills: p.fills})
			}
		}
	}
	add(parts)
	switch {
	case len(r.items) == 0:
		return &value{origin: o, scalar: "", secret: r.secret, standIn: r.standIn, written: r.written}
	case len(r.items) == 1 && r.items[0].kind == scalar:
		return &value{origin: o, scalar: r.items[0].scalar, secret: r.secret, standIn: r.standIn, written: r.written, fills: r.items[0].fills}
	}
	return r
}

func formatScalar(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// plain converts v to a plain Go value. What is open becomes the text of its
// expression.
func (v *value) plain() any {
	switch v.kind {
	case reference:
		return "{{ ." + v.name + " }}"
	case text:
		var b strings.Builder
		for _, p := range v.items {
			b.WriteString(p.plain().(string))
		}
		return b.String()
	case array:
		r := make([]any, 0, len(v.items))
		for _, c := range v.items {
			r = append(r, c.plain())
		}
		return r
	case object:
		r := make(map[string]any, len(v.fields))
		for k, c := range v.fields {
			r[k] = c.plain()
		}
		return r
	}
	return v.scalar
}

// typeOf returns the type of v, and "" for null.
func (v *value) typeOf(vars map[string]*variable) document.Type {
	switch v.kind {
	case reference:
		if v.name != idName {
			return vars[v.name].Type
		}
	case array:
		return document.List
	case object:
		return document.Object
	case scalar:
		switch v.scalar.(type) {
		case nil:
			return ""
		case bool:
			return document.Boolean
		case string:
		default:
			return document.Number
		}
	}
	return document.String
}

// checkType reports a value that cannot fill a variable of type want.
func (v *value) checkType(want document.Type, vars map[string]*variable) error {
	switch got := v.typeOf(vars); got {
	case want:
		return nil
	case "":
		return v.errorf("must be %s, not null", withArticle(want))
	default:
		return v.errorf("must be %s, not %s", withArticle(want), withArticle(got))
	}
}

func withArticle(t document.Type) string {
	if t == document.Object {
		return "an object"
	}
	return "a " + string(t)
}

// checkTexts reports lists and objects inside a text.
func (v *value) checkTexts(vars map[string]*variable) error {
	for _, c := range v.children() {
		if t := c.typeOf(vars); v.kind == text && (t == document.List || t == document.Object) {
			return v.errorf("%q is %s and cannot be part of a text", c.name, withArticle(t))
		}
		if err := c.checkTexts(vars); err != nil {
			return err
		}
	}
	return nil
}
