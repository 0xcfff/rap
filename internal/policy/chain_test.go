package policy_test

import (
	"context"
	"errors"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

// threeLevels has every case of the table in the spec: p.yaml extends
// middle.yaml, which extends the core policy.
func threeLevels() fakeLoader {
	return fakeLoader{
		"middle.yaml": {
			Extends: "core.http.bearer",
			Vars: map[string]document.Var{
				"tenant":  {},
				"methods": {Default: list{"GET"}, HasDefault: true}, // another default
			},
			Parameters: object{
				"token":   `{{ var "token" }}`, // passed on
				"paths":   `{{ var "paths" }}`, // passed on, with a default
				"hosts":   list{"{{ .tenant }}.example.com"},
				"methods": "{{ .methods }}",
				"header":  "X-Key", // fixed
				// prefix and require are sealed.
			},
		},
		"p.yaml": {
			Extends: "./middle.yaml",
			Vars:    map[string]document.Var{"team": {Type: document.Number}},
			Parameters: object{
				"token":   "{{ .apiKey }}", // a new variable, secret because of what it feeds
				"tenant":  "team-{{ .team }}",
				"methods": `{{ var "methods" }}`,
				// paths is sealed with its default.
			},
		},
	}
}

func vars(name string, v document.Var) map[string]document.Var {
	return map[string]document.Var{name: v}
}

// defaultVar is a variable that gives only a default.
func defaultVar(def any) document.Var { return document.Var{Default: def, HasDefault: true} }

var _ = Describe("policy chains", func() {
	It("resolve the Telegram binding", func() {
		l := fakeLoader{"p.yaml": telegram()}
		b := binding("./p.yaml", object{"token": "env://TELEGRAM_BOT_TOKEN"})
		b.ID = "telegram"
		r := mustEvaluate(l, b)
		Expect(r.Policy).To(Equal("core.http.token"), "policy")
		Expect(r.ResolvedFrom).To(Equal("./p.yaml"), "resolved from")
		Expect(values(r.Parameters)).To(Equal(object{
			"token": secretValue,
			"rules": list{rule(object{"host": "api.telegram.org", "in": list{object{"path": true}}})},
		}), "values")
		Expect(secrets(r.Parameters)).To(Equal("token"), "secrets")

		d, err := describe(l, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(d.Chain).To(Equal([]string{"./p.yaml", "core.http.token"}), "chain")
		Expect(d.Open).To(Equal([]policy.Variable{{Name: "token", Type: document.String, Secret: true, Required: true}}), "open")
		Expect(values(d.Fixed)).To(Equal(object{
			"rules": list{rule(object{"host": "api.telegram.org", "in": list{object{"path": true}}})},
		}), "fixed")
	})

	It("fix, seal, pass on, add variables and change defaults over three levels", func() {
		d, err := describe(threeLevels(), nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(d.Chain).To(Equal([]string{"./p.yaml", "./middle.yaml", "core.http.bearer"}), "chain")
		Expect(d.Open).To(Equal([]policy.Variable{
			{Name: "apiKey", Type: document.String, Secret: true, Required: true},
			{Name: "methods", Type: document.List, Default: list{"GET"}},
			{Name: "team", Type: document.Number, Required: true},
		}), "open")
		Expect(values(d.Fixed)).To(Equal(object{
			"header":  "X-Key",
			"hosts":   list{"team-{{ .team }}.example.com"},
			"paths":   list{"/*"},
			"prefix":  "Bearer ",
			"require": true,
			"token":   "{{ .apiKey }}",
		}), "fixed")

		r := mustEvaluate(threeLevels(), binding("./p.yaml", object{"apiKey": "env://K", "team": 7}))
		Expect(values(r.Parameters)).To(Equal(object{
			"token":   secretValue,
			"header":  "X-Key",
			"hosts":   list{"team-7.example.com"},
			"methods": list{"GET"},
			"paths":   list{"/*"},
			"prefix":  "Bearer ",
			"require": true,
		}), "values")
		Expect(secrets(r.Parameters)).To(Equal("token"), "secrets")

		for name, reason := range map[string]string{
			"header":  "fixed by middle.yaml",
			"prefix":  "sealed by middle.yaml",
			"paths":   "sealed by p.yaml",
			"tenant":  "fixed by p.yaml",
			"nothing": "unknown variable",
		} {
			_, err := evaluate(threeLevels(), binding("./p.yaml", object{"apiKey": "env://K", "team": 7, name: "s3cret"}))
			expectError(err, "b.yaml", "parameters."+name, reason)
		}
	})

	DescribeTable("report problems of a policy", func(p *document.Policy, field, reason string) {
		_, err := describe(fakeLoader{"p.yaml": p}, nil)
		expectError(err, "p.yaml", field, reason)
	},
		Entry("unknown variable", bearer(nil, object{"nothing": "x"}), "parameters.nothing", "unknown variable"),
		Entry("required and not filled", &document.Policy{Extends: "core.http.bearer", Parameters: object{"token": `{{ var "token" }}`}}, "parameters.hosts", "required"),
		Entry("var of an unknown variable", bearer(nil, object{"header": `{{ var "nothing" }}`}), "parameters.header", "nothing"),
		Entry("default of an unknown variable", bearer(nil, object{"header": `{{ (var "nothing").default }}`}), "parameters.header", "nothing"),
		Entry("default that does not exist", bearer(nil, object{"header": `{{ (var "hosts").default }}`}), "parameters.header", "no default"),
		Entry("new and passed on", bearer(nil, object{"header": `{{ var "header" }}{{ .header }}`}), "parameters.header", "both"),
		Entry("declared and passed on", bearer(vars("header", document.Var{}), object{"header": `{{ var "header" }}`}), "parameters.header", "both"),
		Entry("list in text", bearer(nil, object{"header": `X-{{ var "methods" }}`}), "parameters.header", "list"),
		Entry("list in text in a list", bearer(nil, object{"hosts": list{`X-{{ var "methods" }}`}}), "parameters.hosts[0]", "list"),
		Entry("undeclared is a string", bearer(nil, object{"methods": "{{ .methods }}"}), "parameters.methods", "string"),
		Entry("wrong type", bearer(nil, object{"require": "true"}), "parameters.require", "boolean"),
		Entry("null", bearer(nil, object{"header": nil}), "parameters.header", "null"),
		Entry("default of another type", bearer(vars("x", document.Var{Type: document.Number, Default: "s3cret", HasDefault: true}), nil), "vars.x.default", "number"),
		Entry("null default", bearer(vars("x", defaultVar(nil)), nil), "vars.x.default", "null"),
		Entry("variable in a default", bearer(vars("x", defaultVar("{{ .y }}")), nil), "vars.x.default", "default"),
		Entry("var in a default", bearer(vars("x", defaultVar(`{{ var "header" }}`)), nil), "vars.x.default", "default"),
		Entry("literal secret", bearer(nil, object{"token": "s3cret"}), "parameters.token", "secret"),
		Entry("literal secret with id", bearer(nil, object{"token": "s3cret-{{ .id }}"}), "parameters.token", "secret"),
		Entry("pointer in a policy", bearer(nil, object{"token": "env://s3cret"}), "parameters.token", "secret"),
		Entry("default of a secret", bearer(vars("x", document.Var{Secret: true, Default: "s3cret", HasDefault: true}), nil), "vars.x.default", "secret"),
		Entry("default of what becomes the secret", bearer(vars("x", defaultVar("s3cret")), object{"token": "{{ .x }}"}), "vars.x.default", "secret"),
		Entry("default in a text that feeds a secret", bearer(vars("x", defaultVar("s3cret")), object{"token": "sk-{{ .x }}"}), "vars.x.default", "secret"),
		Entry("number in a text that feeds a secret", bearer(vars("x", defaultVar(739)), object{"token": "sk-{{ .x }}"}), "vars.x.default", "secret"),
		Entry("changed default of what feeds a secret", bearer(vars("x", defaultVar(`{{ (var "prefix").default }}s3cret`)), object{"token": "{{ .x }}"}), "vars.x.default", "secret"),
		Entry("unknown odd name", bearer(nil, object{"s3cret value": "x"}), "parameters", "has a field with a wrong name"),
		Entry("unknown name that a secret could be part of", bearer(nil, object{"s3cret.value": "x"}), "parameters", "has a field with a wrong name"),
		Entry("var of an odd name", bearer(nil, object{"header": `{{ var "s3cret value" }}`}), "parameters.header", "unknown variable"),
		Entry("default of an odd name", bearer(nil, object{"header": `{{ (var "s3cret value").default }}`}), "parameters.header", "unknown variable"),
		Entry("expression in a key", bearer(nil, object{"hosts": list{object{"{{ .x }}": 1}}}), "parameters.hosts[0]", "key"),
		Entry("core check", bearer(nil, object{"methods": list{"*", "GET"}}), "parameters.methods", "*"),
		Entry("core check of a default", bearer(vars("m", defaultVar(list{"*", "GET"})), object{"methods": "{{ .m }}"}), "vars.m.default", "*"),
		Entry("no extends", &document.Policy{}, "extends", "required"),
		Entry("unknown core policy", &document.Policy{Extends: "core.nothing"}, "extends", "unknown core policy"),
		Entry("not found", &document.Policy{Extends: "./nothing.yaml"}, "extends", "no such policy"),
	)

	DescribeTable("refuse every other expression", func(text string) {
		_, err := describe(fakeLoader{"p.yaml": bearer(nil, object{"header": text})}, nil)
		expectError(err, "p.yaml", "parameters.header", "only {{ .name }}, {{ .id }} and var are allowed")
	},
		Entry(nil, `{{ env "HOME" }}`),
		Entry(nil, `{{ printf "%s" .x }}`),
		Entry(nil, `{{ print .x }}`),
		Entry(nil, `{{ len .x }}`),
		Entry(nil, `{{ index .x 0 }}`),
		Entry(nil, `{{ html .x }}`),
		Entry(nil, `{{ call .x }}`),
		Entry(nil, `{{ and .x .y }}`),
		Entry(nil, `{{ not .x }}`),
		Entry(nil, `{{ eq .x .y }}`),
		Entry(nil, `{{ .x | var }}`),
		Entry(nil, `{{ .x | printf "%s" }}`),
		Entry(nil, `{{ "header" | var }}`),
		Entry(nil, `{{ if .x }}a{{ end }}`),
		Entry(nil, `{{ if .x }}{{ else }}b{{ end }}`),
		Entry(nil, `{{ range .x }}a{{ end }}`),
		Entry(nil, `{{ with .x }}a{{ end }}`),
		Entry(nil, `{{ define "t" }}a{{ end }}`),
		Entry(nil, `{{ define "t" }}a{{ end }}{{ template "t" }}`),
		Entry(nil, `{{ block "t" . }}a{{ end }}`),
		Entry(nil, `{{ template "t" }}`),
		Entry(nil, `{{ $a := .x }}`),
		Entry(nil, `{{ $ }}`),
		Entry(nil, `{{ $.x }}`),
		Entry(nil, `{{ . }}`),
		Entry(nil, `{{ .x.y }}`),
		Entry(nil, `{{ .x "a" }}`),
		Entry(nil, `{{ (.x) }}`),
		Entry(nil, `{{ (var "header") }}`),
		Entry(nil, `{{ (var "header").type }}`),
		Entry(nil, `{{ (var "header").default.x }}`),
		Entry(nil, `{{ (var "header").default "a" }}`),
		Entry(nil, `{{ var }}`),
		Entry(nil, `{{ var .x }}`),
		Entry(nil, `{{ var "header" "prefix" }}`),
		Entry(nil, `{{ var 1 }}`),
		Entry(nil, `{{ "s3cret" }}`),
		Entry(nil, `{{ 1 }}`),
		Entry(nil, `{{ true }}`),
		Entry(nil, `{{ nil }}`),
		Entry(nil, `{{ "s3cret }}`),
		Entry(nil, `{{ s3cret`),
		Entry(nil, `{{ }}`),
		Entry(nil, `{{ .x-s3cret }}`),
	)

	It("keep the type of a whole value", func() {
		p := bearer(map[string]document.Var{
			"n":       {Type: document.Number},
			"flag":    {Default: true, HasDefault: true}, // a type from the default
			"allowed": {Type: document.List},
			"copy":    {Default: `{{ (var "methods").default }}`, HasDefault: true},
			"host":    {},
		}, object{
			"require": "{{ .flag }}",
			"paths":   "{{ .allowed }}",
			"methods": "{{ .copy }}",
			"hosts":   list{"{{ .host }}", "h{{ .n }}.example.com"},
			"header":  `{{- (var "header").default -}}`,
			"prefix":  "{{ .n }} {{ .flag }} ",
		})
		params := object{"token": "env://T", "n": 1.5, "allowed": list{"/a"}, "host": "b.example.com", "flag": false}
		r := mustEvaluate(fakeLoader{"p.yaml": p}, binding("./p.yaml", params))
		Expect(values(r.Parameters)).To(Equal(object{
			"token": secretValue, "require": false, "paths": list{"/a"}, "methods": list{"*"},
			"hosts": list{"b.example.com", "h1.5.example.com"}, "header": "Authorization",
			"prefix": "1.5 false ",
		}), "values")

		// A whole value inside a list or object keeps its type too.
		q := telegram()
		q.Vars = map[string]document.Var{"m": {Type: document.List}, "r": {Type: document.Boolean}}
		q.Parameters["rules"] = list{object{"host": "a.example.com", "methods": "{{ .m }}", "require": "{{ .r }}"}}
		r = mustEvaluate(fakeLoader{"p.yaml": q}, binding("./p.yaml", object{"token": "env://T", "m": list{"GET"}, "r": false}))
		Expect(values(r.Parameters)["rules"]).To(Equal(list{rule(object{"host": "a.example.com", "methods": list{"GET"}, "require": false})}), "rules")
	})

	It("do not read expressions in the values of a binding", func() {
		l := fakeLoader{"p.yaml": bearer(nil, object{"prefix": `{{ var "prefix" }}`, "header": "X-{{ .h }}"})}
		e := policy.NewEvaluator(l)
		p := &fakePointers{values: map[string]any{"env://T": "{{ .h }}{{ .id }}{{"}}
		r, err := e.Evaluate(context.Background(), binding("./p.yaml", object{"token": "env://T", "prefix": "{{ .id }}", "h": "A"}), p)
		Expect(err).NotTo(HaveOccurred())
		v := values(r.Parameters)
		Expect(v["token"]).To(Equal("{{ .h }}{{ .id }}{{"), "token")
		Expect(v["prefix"]).To(Equal("{{ .id }}"), "prefix")
	})

	It("spread secrecy to whatever feeds a secret", func() {
		// The user name and the key both feed the token, so both are secret, also
		// through a level that says nothing about it.
		l := fakeLoader{
			"middle.yaml": bearer(map[string]document.Var{"user": {}, "key": {Secret: false}},
				object{"token": "{{ .user }}:{{ .key }}"}),
			"p.yaml": {Extends: "./middle.yaml", Parameters: object{"key": "{{ .a }}-{{ .b }}", "user": `{{ var "user" }}`}},
		}
		d, err := describe(l, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(openNames(d.Open)).To(Equal("a b user"), "open")
		Expect(d.Open).To(HaveEach(HaveField("Secret", true)))
		Expect(secrets(d.Fixed)).To(Equal("token"))
		r := mustEvaluate(l, binding("./p.yaml", object{"a": "env://A", "b": "env://B", "user": "env://U"}))
		Expect(values(r.Parameters)["token"]).To(Equal(secretValue+":"+secretValue+"-"+secretValue), "token")
		Expect(secrets(r.Parameters)).To(Equal("token"), "secrets")

		_, err = evaluate(l, binding("./p.yaml", object{"a": "s3cret", "b": "env://B", "user": "env://U"}))
		expectError(err, "b.yaml", "parameters.a", "secret")
	})

	It("make a parameter secret that contains a secret", func() {
		// The secret passes a variable that is not secret by itself.
		l := fakeLoader{
			"middle.yaml": bearer(nil, object{"hosts": list{"{{ .tenant }}.example.com"}}),
			"p.yaml": {
				Extends:    "./middle.yaml",
				Vars:       map[string]document.Var{"hidden": {Secret: true}},
				Parameters: object{"token": `{{ var "token" }}`, "tenant": "{{ .hidden }}"},
			},
		}
		r := mustEvaluate(l, binding("./p.yaml", object{"token": "env://T", "hidden": "env://H"}))
		Expect(secrets(r.Parameters)).To(Equal("hosts token"), "secrets")

		d, err := describe(l, object{"hidden": "s3cret"})
		Expect(err).NotTo(HaveOccurred())
		Expect(secrets(d.Fixed)).To(Equal("hosts"), "fixed secrets")
		Expect(openNames(d.Open)).To(Equal("token"), "open")
		Expect(fmt.Sprintf("%v", d.Fixed)).NotTo(ContainSubstring("s3cret"))

		// A core check on a secret names the field only.
		p := &fakePointers{values: map[string]any{"env://H": "s3cret/x"}}
		_, err = policy.NewEvaluator(l).Evaluate(context.Background(), binding("./p.yaml", object{"token": "env://T", "hidden": "env://H"}), p)
		expectError(err, "middle.yaml", "parameters.hosts[0]", "host")
	})

	It("refuse a default that a later level makes secret", func() {
		l := fakeLoader{
			"middle.yaml": bearer(vars("user", defaultVar("s3cret")),
				object{"token": `{{ var "token" }}`, "header": "X-{{ .user }}"}),
			"p.yaml": {Extends: "./middle.yaml", Parameters: object{"token": `a{{ var "user" }}`, "user": `{{ var "user" }}`}},
		}
		_, err := describe(l, nil)
		expectError(err, "middle.yaml", "vars.user.default", "secret")

		l["p.yaml"].Parameters = object{"token": `{{ var "token" }}`, "user": `{{ var "user" }}`}
		_, err = describe(l, nil)
		Expect(err).NotTo(HaveOccurred(), "it feeds no secret")
	})

	Context("with a default of a core policy that feeds a secret", func() {
		middle := func() *document.Policy {
			return bearer(nil, object{"token": `{{ var "header" }}:{{ .key }}`, "header": `{{ var "header" }}`, "prefix": `{{ var "prefix" }}`})
		}

		It("accept it and keep it secret", func() {
			l := fakeLoader{"p.yaml": middle()}
			r := mustEvaluate(l, binding("./p.yaml", object{"key": "env://K"}))
			Expect(values(r.Parameters)).To(HaveKeyWithValue("header", "Authorization"))
			Expect(secrets(r.Parameters)).To(Equal("header token"))
			d, err := describe(l, nil)
			Expect(err).NotTo(HaveOccurred())
			Expect(openNames(d.Open)).To(Equal("header key prefix"))
			Expect(d.Open[:2]).To(HaveEach(HaveField("Secret", true)))
			Expect(d.Open[2].Secret).To(BeFalse())
			Expect(fmt.Sprintf("%v %+v %#v", d.Open, d.Open, d.Open)).NotTo(ContainSubstring("Authorization"))
		})

		It("keep the secrecy of a variable that takes the default", func() {
			l := fakeLoader{"middle.yaml": middle(), "p.yaml": {
				Extends:    "./middle.yaml",
				Vars:       vars("h", defaultVar(`{{ (var "header").default }}`)),
				Parameters: object{"key": `{{ var "key" }}`, "header": "{{ .h }}"},
			}}
			d, err := describe(l, nil)
			Expect(err).NotTo(HaveOccurred())
			Expect(openNames(d.Open)).To(Equal("h key"))
			Expect(d.Open).To(HaveEach(HaveField("Secret", true)))

			l["p.yaml"].Vars = vars("h", defaultVar(`{{ (var "header").default }}-s3cret`))
			_, err = describe(l, nil)
			expectError(err, "p.yaml", "vars.h.default", "secret")
		})

		It("keep the secrecy of a parameter that takes the default", func() {
			l := fakeLoader{"middle.yaml": middle(), "p.yaml": {
				Extends:    "./middle.yaml",
				Parameters: object{"key": `{{ var "key" }}`, "header": `{{ var "header" }}`, "prefix": `{{ (var "header").default }} `},
			}}
			r := mustEvaluate(l, binding("./p.yaml", object{"key": "env://K"}))
			Expect(values(r.Parameters)).To(HaveKeyWithValue("prefix", "Authorization "))
			Expect(secrets(r.Parameters)).To(Equal("header prefix token"))
		})
	})

	It("report cycles", func() {
		l := fakeLoader{
			"p.yaml":   {Extends: "./a/q.yaml"},
			"a/q.yaml": {Extends: "../p.yaml"},
		}
		_, err := describe(l, nil)
		expectError(err, "a/q.yaml", "extends", "cycle: p.yaml -> a/q.yaml -> p.yaml")
		_, err = describe(fakeLoader{"p.yaml": {Extends: "./p.yaml"}}, nil)
		expectError(err, "p.yaml", "extends", "cycle")
	})

	Describe("with a wrong binding", func() {
		l := fakeLoader{"p.yaml": bearer(map[string]document.Var{
			"n": {Type: document.Number, Default: 1, HasDefault: true},
			"o": {Type: document.Object, Default: object{}, HasDefault: true},
		}, object{"header": `{{ var "header" }}`, "methods": `{{ var "methods" }}`})}

		DescribeTable("report the field and read nothing", func(change object, field, reason string) {
			params := object{"token": "env://T"}
			for k, v := range change {
				params[k] = v
			}
			if len(change) == 0 {
				delete(params, "token")
			}
			p := &fakePointers{}
			_, err := policy.NewEvaluator(l).Evaluate(context.Background(), binding("./p.yaml", params), p)
			expectError(err, "b.yaml", field, reason)
			Expect(p.asked).To(BeEmpty())
		},
			Entry("missing", object{}, "parameters.token", "required"),
			Entry("literal secret", object{"token": "s3cret"}, "parameters.token", "secret"),
			Entry("URL as secret", object{"token": "https://s3cret"}, "parameters.token", "secret"),
			Entry("number as secret", object{"token": 5}, "parameters.token", "secret"),
			Entry("null", object{"header": nil}, "parameters.header", "null"),
			Entry("type", object{"n": "s3cret"}, "parameters.n", "number"),
			Entry("nested pointer", object{"methods": list{"env://M"}}, "parameters.methods[0]", "pointer"),
			Entry("pointer in an object", object{"o": object{"k": "env://M"}}, "parameters.o.k", "pointer"),
			Entry("pointer for a list", object{"methods": "env://M"}, "parameters.methods", "pointer"),
		)

		It("report a policy that does not exist", func() {
			_, err := evaluate(l, binding("./other.yaml", nil))
			expectError(err, "b.yaml", "policy", "no such policy")
		})

		It("report all problems at their place in the file", func() {
			b := binding("./p.yaml", object{"header": 1, "nothing": 1})
			b.Source = diag.Source{File: "b.yaml", Prefix: "bindings[1]", Lines: map[string]int{"bindings[1].parameters": 9}}
			_, err := evaluate(l, b)
			for _, field := range []string{"header", "nothing", "token"} {
				expectError(err, "b.yaml:9", "bindings[1].parameters."+field, "")
			}
		})
	})

	It("read pointers, convert them and keep the cause of a failure", func() {
		l := fakeLoader{"p.yaml": bearer(map[string]document.Var{"n": {Type: document.Number}, "f": {Type: document.Boolean}},
			object{"header": "X-{{ .n }}", "require": "{{ .f }}", "prefix": `{{ var "prefix" }}`})}
		params := object{"token": "env://T", "n": "env://N", "f": "env://F", "prefix": "https://x"}
		p := &fakePointers{values: map[string]any{"env://N": "42", "env://F": "false"}}
		r, err := policy.NewEvaluator(l).Evaluate(context.Background(), binding("./p.yaml", params), p)
		Expect(err).NotTo(HaveOccurred())
		v := values(r.Parameters)
		Expect(v["header"]).To(Equal("X-42"), "number")
		Expect(v["require"]).To(Equal(false), "boolean")
		Expect(v["prefix"]).To(Equal("https://x"), "literal")
		Expect(p.asked).To(Equal([]policy.Pointer{
			{Text: "env://F", File: "b.yaml", Binding: "crm", Name: "f", Type: document.Boolean},
			{Text: "env://N", File: "b.yaml", Binding: "crm", Name: "n", Type: document.Number},
			{Text: "env://T", File: "b.yaml", Binding: "crm", Name: "token", Type: document.String, Secret: true},
		}), "asked")

		for text, want := range map[string]struct{ field, reason string }{
			"env://N": {"parameters.n", "not a number"},
			"env://F": {"parameters.f", "not a boolean"},
		} {
			p := &fakePointers{values: map[string]any{"env://N": "42", "env://F": "false"}}
			p.values[text] = "s3cret"
			_, err := policy.NewEvaluator(l).Evaluate(context.Background(), binding("./p.yaml", params), p)
			expectError(err, "b.yaml", want.field, want.reason)
		}
		cause := errors.New("is not set")
		p.values["env://T"] = fmt.Errorf("env://T: %w", cause)
		for _, b := range []document.Binding{
			binding("./p.yaml", params),
			binding(policy.RenderSecrets, object{"token": "env://T"}),
		} {
			_, err = policy.NewEvaluator(l).Evaluate(context.Background(), b, p)
			expectError(err, "b.yaml", "parameters.token", "env://T: is not set")
			Expect(err).To(MatchError(cause))
		}
	})

	It("do not take text in a policy for a pointer", func() {
		l := fakeLoader{"p.yaml": bearer(nil, object{"prefix": "env://NEVER"})}
		p := &fakePointers{}
		r, err := policy.NewEvaluator(l).Evaluate(context.Background(), binding("./p.yaml", object{"token": "env://T"}), p)
		Expect(err).NotTo(HaveOccurred())
		Expect(values(r.Parameters)).To(HaveKeyWithValue("prefix", "env://NEVER"))
		Expect(p.asked).To(HaveLen(1), "only the token")
	})

	It("put the ID of the binding into values and defaults", func() {
		l := fakeLoader{"p.yaml": bearer(vars("key", defaultVar("X-{{ .id }}")), object{"header": "{{ .key }}", "prefix": "{{ .id }}: "})}
		d, err := describe(l, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(d.Open).To(ContainElement(policy.Variable{Name: "key", Type: document.String, Default: "X-{{ .id }}"}))
		Expect(values(d.Fixed)).To(HaveKeyWithValue("prefix", "{{ .id }}: "))
		r := mustEvaluate(l, binding("./p.yaml", object{"token": "env://T"}))
		Expect(values(r.Parameters)).To(And(HaveKeyWithValue("header", "X-crm"), HaveKeyWithValue("prefix", "crm: ")))
	})

	It("leave missing values of a partial binding open", func() {
		l := threeLevels()
		b := binding("./p.yaml", object{"team": 7})
		b.Partial = true
		r := mustEvaluate(l, b)
		Expect(r.Open).To(Equal([]policy.Variable{
			{Name: "apiKey", Type: document.String, Secret: true, Required: true},
			{Name: "methods", Type: document.List, Default: list{"GET"}},
		}), "open")
		Expect(values(r.Fixed)).To(And(HaveKeyWithValue("token", "{{ .apiKey }}"), HaveKeyWithValue("hosts", list{"team-7.example.com"}), Not(HaveKey("methods"))))
		v := values(r.Parameters)
		Expect(v).NotTo(HaveKey("token"))
		Expect(v["hosts"]).To(Equal(list{"team-7.example.com"}), "hosts")
		Expect(v["methods"]).To(Equal(list{"GET"}), "methods")

		b.Parameters["paths"] = list{"/x"}
		_, err := evaluate(l, b)
		expectError(err, "b.yaml", "parameters.paths", "sealed")
	})

	It("can be tried with values that Describe gets", func() {
		d, err := describe(threeLevels(), object{"apiKey": "s3cret", "team": "7"})
		Expect(err).NotTo(HaveOccurred())
		Expect(openNames(d.Open)).To(Equal("methods"), "open")
		Expect(values(d.Fixed)["hosts"]).To(Equal(list{"team-7.example.com"}), "hosts")
		Expect(secrets(d.Fixed)).To(Equal("token"), "secrets")
		Expect(fmt.Sprintf("%+v", d)).NotTo(ContainSubstring("s3cret"))

		for name, reason := range map[string]string{"team": "number", "paths": "sealed", "nothing": "unknown variable"} {
			_, err := describe(threeLevels(), object{name: "s3cret"})
			expectError(err, "Describe(set)", name, reason)
		}
	})

	It("can be described from a core policy on", func() {
		e := policy.NewEvaluator(nil)
		d, err := e.Describe(context.Background(), "core.http.bearer", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(d.Chain).To(Equal([]string{"core.http.bearer"}), "chain")
		Expect(d.Open).To(Equal([]policy.Variable{
			{Name: "header", Type: document.String, Default: "Authorization"},
			{Name: "hosts", Type: document.List, Required: true},
			{Name: "methods", Type: document.List, Default: list{"*"}},
			{Name: "paths", Type: document.List, Default: list{"/*"}},
			{Name: "prefix", Type: document.String, Default: "Bearer "},
			{Name: "require", Type: document.Boolean, Default: true},
			{Name: "token", Type: document.String, Secret: true, Required: true},
		}), "open")
		Expect(len(d.Fixed)).To(Equal(0), "fixed")

		d, err = e.Describe(context.Background(), policy.RenderSecrets, object{"any name": "s3cret"})
		Expect(err).NotTo(HaveOccurred())
		Expect(secrets(d.Fixed)).To(Equal("any name"), "render secrets")

		_, err = describe(fakeLoader{}, nil)
		Expect(err).To(MatchError("./p.yaml: no such policy"))
	})
})
