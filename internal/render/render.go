// Package render fills templates with resolved bindings and values.
package render

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"strings"
	"text/template"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

// Render executes a template. name is what errors call it.
//
// Bindings to core.render.secrets become part of .values, all others are
// listed in .bindings, where .parameters leaves out what is in .secrets. Of
// several values files the later one wins. It is an error if a name is in both
// a binding and a values file or in two bindings, if a binding is partial, or
// if a placeholder is part of another one or equal to it.
func Render(name, text string, bindings []*policy.ResolvedBinding, values []*document.Values) ([]byte, error) {
	t, err := template.New(name).Funcs(funcs(text)).Parse(text)
	if err != nil {
		return nil, parseError(name, err)
	}
	refuseMissing(t)

	merged, valuesErr := mergeValues(bindings, values)
	if err := errors.Join(checkComplete(bindings), checkPlaceholders(bindings), valuesErr); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = t.Execute(&out, map[string]any{"bindings": bindingList(bindings), "values": merged})
	if err != nil {
		return nil, execError(name, err)
	}
	return out.Bytes(), nil
}

func givesAccess(b *policy.ResolvedBinding) bool { return b.Policy != policy.RenderSecrets }

// bindingList is the content of .bindings. A binding whose core policy has no
// placeholder has no key for it, so that using it is an error.
func bindingList(bindings []*policy.ResolvedBinding) []any {
	list := []any{}
	for _, b := range bindings {
		if !givesAccess(b) {
			continue
		}
		parameters, secrets := map[string]any{}, map[string]any{}
		entry := map[string]any{
			"id":         b.ID,
			"policy":     b.Policy,
			"parameters": parameters,
			"secrets":    secrets,
			"metadata":   cloneMap(b.Metadata),
		}
		for _, p := range b.Parameters {
			if p.Secret {
				secrets[p.Name] = clone(p.Value)
			} else {
				parameters[p.Name] = clone(p.Value)
			}
			if p.Name == "placeholder" {
				entry["placeholder"] = p.Value
			}
		}
		list = append(list, entry)
	}
	return list
}

// mergeValues is the content of .values.
func mergeValues(bindings []*policy.ResolvedBinding, files []*document.Values) (map[string]any, error) {
	merged := map[string]any{}
	owner, err := secretNames(bindings, func(p policy.Parameter) { merged[p.Name] = clone(p.Value) })
	errs := []error{err}
	for _, f := range files {
		for _, name := range slices.Sorted(maps.Keys(f.Data)) {
			if o := owner[name]; o != nil {
				errs = append(errs, f.Source.Errorf(diag.Join("", name), "binding %q in %s has the same name", o.ID, o.Source.File))
				continue
			}
			merged[name] = clone(f.Data[name])
		}
	}
	return merged, errors.Join(errs...)
}

// CheckNames reports names that several core.render.secrets bindings share. It
// is part of Render, and here for commands that do not render.
func CheckNames(bindings []*policy.ResolvedBinding) error {
	_, err := secretNames(bindings, func(policy.Parameter) {})
	return err
}

// secretNames calls add for every secret for templates and returns the binding
// of each name.
func secretNames(bindings []*policy.ResolvedBinding, add func(policy.Parameter)) (map[string]*policy.ResolvedBinding, error) {
	var errs []error
	owner := map[string]*policy.ResolvedBinding{}
	for _, b := range bindings {
		if givesAccess(b) {
			continue
		}
		for _, p := range b.Parameters {
			if o := owner[p.Name]; o != nil {
				errs = append(errs, b.Source.Errorf(diag.Join("parameters", p.Name), "binding %q in %s has the same name", o.ID, o.Source.File))
				continue
			}
			owner[p.Name] = b
			add(p)
		}
	}
	return owner, errors.Join(errs...)
}

func checkComplete(bindings []*policy.ResolvedBinding) error {
	var errs []error
	for _, b := range bindings {
		for _, v := range b.Open {
			errs = append(errs, b.Source.Errorf("parameters."+v.Name, "has no value; a partial binding cannot be rendered"))
		}
	}
	return errors.Join(errs...)
}

// checkPlaceholders makes sure that replacing one placeholder never touches
// another. Equal ones are refused too: a request would not tell which of the
// two secrets it needs. The values stay out of the error, as a secret may feed
// a placeholder. Stand-ins are left out: they can be equal where the real
// values are not.
func checkPlaceholders(bindings []*policy.ResolvedBinding) error {
	type holder struct {
		*policy.ResolvedBinding
		placeholder string
	}
	var (
		seen []holder
		errs []error
	)
	for _, b := range bindings {
		if !givesAccess(b) {
			continue
		}
		for _, p := range b.Parameters {
			text, ok := p.Value.(string)
			if p.Name != "placeholder" || !ok || p.StandIn {
				continue
			}
			for _, o := range seen {
				relation := ""
				switch {
				case text == o.placeholder:
					relation = "is equal to"
				case strings.Contains(o.placeholder, text):
					relation = "is part of"
				case strings.Contains(text, o.placeholder):
					relation = "contains"
				default:
					continue
				}
				errs = append(errs, b.Source.Errorf("parameters.placeholder",
					"the placeholder of binding %q %s that of binding %q in %s", b.ID, relation, o.ID, o.Source.File))
			}
			seen = append(seen, holder{b, text})
		}
	}
	return errors.Join(errs...)
}

// clone copies lists and maps, because functions such as set change them.
func clone(v any) any {
	switch v := v.(type) {
	case map[string]any:
		return cloneMap(v)
	case []any:
		list := make([]any, len(v))
		for i, e := range v {
			list[i] = clone(e)
		}
		return list
	default:
		return v
	}
}

func cloneMap(m map[string]any) map[string]any {
	c := make(map[string]any, len(m))
	for k, v := range m {
		c[k] = clone(v)
	}
	return c
}
