// Package render fills templates with resolved bindings and values.
package render

import (
	"text/template"

	sprig "github.com/go-task/slim-sprig/v3"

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
// if a placeholder is part of another one.
func Render(name, text string, bindings []*policy.ResolvedBinding, values []*document.Values) ([]byte, error) {
	if _, err := template.New(name).Funcs(funcs()).Parse(text); err != nil {
		return nil, err
	}
	return nil, diag.NotImplemented("rendering templates")
}

// funcs returns the functions a template can call. Templates may come from
// other repositories, so nothing here reaches outside the data passed in.
func funcs() template.FuncMap {
	m := sprig.TxtFuncMap()
	for _, name := range []string{"env", "expandenv", "getHostByName"} {
		delete(m, name)
	}
	return m
}
