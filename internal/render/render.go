// Package render fills templates with resolved bindings and values.
package render

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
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
// a binding and a values file or in two bindings, or if a binding is partial.
func Render(name, text string, bindings []*policy.ResolvedBinding, values []*document.Values) ([]byte, error) {
	t, err := template.New(name).Funcs(funcs(text)).Parse(text)
	if err != nil {
		return nil, parseError(name, err)
	}
	refuseMissing(t)

	merged, valuesErr := mergeValues(bindings, values)
	if err := errors.Join(checkComplete(bindings), valuesErr); err != nil {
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

// bindingList is the content of .bindings.
func bindingList(bindings []*policy.ResolvedBinding) []any {
	list := []any{}
	for _, b := range bindings {
		if !givesAccess(b) {
			continue
		}
		parameters, secrets := map[string]any{}, map[string]any{}
		for _, p := range b.Parameters {
			if p.Secret {
				secrets[p.Name] = clone(p.Value)
			} else {
				parameters[p.Name] = clone(p.Value)
			}
		}
		binding := map[string]any{
			"id":         b.ID,
			"policy":     b.Policy,
			"policyId":   b.PolicyID,
			"parameters": parameters,
			"secrets":    secrets,
			"metadata":   cloneMap(b.Metadata),
		}
		if b.PolicyTitle != "" { // printing one that does not exist is an error
			binding["policyTitle"] = b.PolicyTitle
		}
		list = append(list, binding)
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
				errs = append(errs, f.Source.Errorf(diag.Join("", name), "%s has the same name", place(o)))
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
				errs = append(errs, b.Source.Errorf(diag.Join("parameters", p.Name), "%s has the same name", place(o)))
				continue
			}
			owner[p.Name] = b
			add(p)
		}
	}
	return owner, errors.Join(errs...)
}

// place names a binding and its file, if it has one.
func place(b *policy.ResolvedBinding) string {
	if b.Source.InCode {
		return b.Source.File
	}
	return fmt.Sprintf("binding %q in %s", b.ID, b.Source.File)
}

func checkComplete(bindings []*policy.ResolvedBinding) error {
	var errs []error
	for _, b := range bindings {
		for _, v := range b.Open {
			if v.Required {
				errs = append(errs, b.Source.Errorf("parameters."+v.Name, "has no value; a partial binding cannot be rendered"))
			}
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
