package policy_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

type (
	object = map[string]any
	list   = []any
)

// secretValue is what pointers return in most tests. No error may contain it.
const secretValue = "s3cret-value"

// fakeLoader holds policies by path.
type fakeLoader map[string]*document.Policy

func (l fakeLoader) Load(_ context.Context, ref string, from policy.Address) (*policy.Loaded, error) {
	file := path.Join(path.Dir(from.Path), ref)
	p, ok := l[file]
	if !ok {
		return nil, errors.New("no such policy")
	}
	p.Source.File = file
	if p.ID == "" {
		p.ID = file // every policy has one
	}
	return &policy.Loaded{Address: policy.Address{Path: file}, Policy: p}, nil
}

// fakePointers answers for env:// and remembers what was asked.
type fakePointers struct {
	values map[string]any // by pointer; others give secretValue
	asked  []policy.Pointer
}

func (p *fakePointers) IsPointer(v string) bool { return strings.HasPrefix(v, "env://") }

func (p *fakePointers) NoResolver(string) string { return "" }

func (p *fakePointers) Value(_ context.Context, ptr policy.Pointer) (any, error) {
	p.asked = append(p.asked, ptr)
	v, ok := p.values[ptr.Text]
	if !ok {
		return secretValue, nil
	}
	if err, ok := v.(error); ok {
		return nil, err
	}
	return v, nil
}

func binding(ref string, params object) document.Binding {
	return document.Binding{Source: diag.Source{File: "b.yaml"}, Base: "b.yaml", ID: "crm", Policy: ref, Parameters: params}
}

func evaluate(l fakeLoader, b document.Binding) (*policy.ResolvedBinding, error) {
	return policy.NewEvaluator(l).Evaluate(context.Background(), b, &fakePointers{})
}

func mustEvaluate(l fakeLoader, b document.Binding) *policy.ResolvedBinding {
	GinkgoHelper()
	r, err := evaluate(l, b)
	Expect(err).NotTo(HaveOccurred())
	return r
}

func values(ps []policy.Parameter) object {
	m := object{}
	for _, p := range ps {
		m[p.Name] = p.Value
	}
	return m
}

func secrets(ps []policy.Parameter) string {
	var names []string
	for _, p := range ps {
		if p.Secret {
			names = append(names, p.Name)
		}
	}
	return strings.Join(names, " ")
}

// expectError checks that err is a *diag.Error that names file and field,
// gives the reason and has no secret in it.
func expectError(err error, file, field, reason string) {
	GinkgoHelper()
	Expect(err).To(HaveOccurred())
	var d *diag.Error
	Expect(errors.As(err, &d)).To(BeTrue(), "not a *diag.Error: %v", err)
	Expect(err.Error()).To(And(ContainSubstring(file+": "+field+": "), ContainSubstring(reason)))
	for e := err; e != nil; e = errors.Unwrap(e) {
		Expect(fmt.Sprintf("%v %+v %#v", e, e, e)).NotTo(ContainSubstring("s3cret"))
	}
}

// bearer is a policy for core.http.bearer. token and hosts are filled unless
// params does it.
func bearer(vars map[string]document.Var, params object) *document.Policy {
	p := object{"token": `{{ var "token" }}`, "hosts": list{"api.example.com"}}
	for k, v := range params {
		p[k] = v
	}
	return &document.Policy{Extends: "core.http.bearer", Vars: vars, Parameters: p}
}

func describe(l fakeLoader, set object) (*policy.Description, error) {
	return policy.NewEvaluator(l).Describe(context.Background(), "./p.yaml", set)
}

func openNames(vs []policy.Variable) string {
	var names []string
	for _, v := range vs {
		names = append(names, v.Name)
	}
	return strings.Join(names, " ")
}

// rule returns a rule as it is evaluated: the given fields over the defaults.
func rule(fields object) object {
	r := object{
		"methods": list{"*"}, "paths": list{"/*"}, "require": true,
		"in": list{object{"header": "Authorization", "prefix": "Bearer "}},
	}
	maps.Copy(r, fields)
	return r
}

func telegram() *document.Policy {
	return &document.Policy{
		Extends: "core.http.token",
		Parameters: object{
			"token": `{{ var "token" }}`,
			"rules": list{object{"host": "api.telegram.org", "in": list{object{"path": true}}}},
		},
	}
}
