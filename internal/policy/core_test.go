package policy_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

// bearerWith and ruleWith bind a core policy with one value changed.
func bearerWith(name string, value any) document.Binding {
	p := object{"token": "env://T", "hosts": list{"a.example.com"}}
	p[name] = value
	return binding("core.http.bearer", p)
}

func ruleWith(name string, value any) document.Binding {
	r := object{"host": "a.example.com"}
	if value == nil {
		delete(r, name)
	} else {
		r[name] = value
	}
	return binding("core.http.token", object{"token": "env://T", "rules": list{r}})
}

var _ = Describe("core policies", func() {
	DescribeTable("have variables with defaults", func(ref string, params, want object, secret string) {
		r := mustEvaluate(nil, binding(ref, params))
		Expect(values(r.Parameters)).To(Equal(want))
		Expect(secrets(r.Parameters)).To(Equal(secret))
		Expect(r.Policy).To(Equal(ref))
		Expect(r.ResolvedFrom).To(Equal(ref))
		Expect(r.ID).To(Equal("crm"))
		Expect(r.Open).To(BeEmpty())
		for i := 1; i < len(r.Parameters); i++ {
			Expect(r.Parameters[i-1].Name < r.Parameters[i].Name).To(BeTrue(), "sorted by name")
		}
	},
		Entry(nil,
			"core.http.bearer",
			object{"token": "env://T", "hosts": list{"api.example.com"}},
			object{
				"token": secretValue, "hosts": list{"api.example.com"},
				"header": "Authorization", "prefix": "Bearer ",
				"methods": list{"*"}, "paths": list{"/*"}, "require": true,
				"placeholder": "rap-crm-placeholder",
			},
			"token",
		),
		Entry(nil,
			"core.http.basic",
			object{"username": "me", "password": "env://P", "hosts": list{"api.example.com"}},
			object{
				"username": "me", "password": secretValue, "hosts": list{"api.example.com"},
				"methods": list{"*"}, "paths": list{"/*"}, "require": true,
				"placeholder": "rap-crm-placeholder",
			},
			"password",
		),
		Entry(nil,
			"core.http.token",
			object{"token": "env://T", "rules": list{object{"host": "api.example.com"}}},
			object{
				"token": secretValue, "rules": list{object{"host": "api.example.com"}},
				"placeholder": "rap-crm-placeholder",
			},
			"token",
		),
	)

	// Without a field the binding is valid.
	DescribeTable("check their values", func(b document.Binding, field, reason string) {
		_, err := evaluate(nil, b)
		if field == "" {
			Expect(err).NotTo(HaveOccurred())
			return
		}
		expectError(err, "b.yaml", field, reason)
	},
		Entry("methods", bearerWith("methods", list{"GET", "POST"}), "", ""),
		Entry("star with others", bearerWith("methods", list{"*", "GET"}), "parameters.methods", "*"),
		Entry("no methods", bearerWith("methods", list{}), "parameters.methods", "empty"),
		Entry("method not a string", bearerWith("methods", list{1}), "parameters.methods[0]", "string"),
		Entry("method with space", bearerWith("methods", list{"GET s3cret"}), "parameters.methods[0]", "method"),
		Entry("methods not a list", bearerWith("methods", "GET"), "parameters.methods", "list"),
		Entry("paths", bearerWith("paths", list{"/", "/x", "/x/*", "/*"}), "", ""),
		Entry("path without slash", bearerWith("paths", list{"/ok", "s3cret"}), "parameters.paths[1]", "/"),
		Entry("star inside a segment", bearerWith("paths", list{"/x*"}), "parameters.paths[0]", "*"),
		Entry("star in the middle", bearerWith("paths", list{"/x/*/y"}), "parameters.paths[0]", "*"),
		Entry("no paths", bearerWith("paths", list{}), "parameters.paths", "empty"),
		Entry("require false", bearerWith("require", false), "", ""),
		Entry("require not boolean", bearerWith("require", "yes"), "parameters.require", "boolean"),
		Entry("no hosts", bearerWith("hosts", list{}), "parameters.hosts", "empty"),
		Entry("host is a URL", bearerWith("hosts", list{"https://s3cret.example.com"}), "parameters.hosts[0]", "host"),
		Entry("host with port", bearerWith("hosts", list{"localhost:8080"}), "", ""),
		Entry("empty placeholder", bearerWith("placeholder", ""), "parameters.placeholder", "empty"),
		Entry("placeholder of two lines", bearerWith("placeholder", "a\nb"), "parameters.placeholder", "line"),
		Entry("empty header", bearerWith("header", ""), "parameters.header", "header"),
		Entry("header with colon", bearerWith("header", "X-Key:"), "parameters.header", "header"),
		Entry("prefix of two lines", bearerWith("prefix", "a\r\nb"), "parameters.prefix", "line"),
		Entry("empty prefix", bearerWith("prefix", ""), "", ""),

		Entry("rule without host", ruleWith("host", nil), "parameters.rules[0].host", "required"),
		Entry("rule host", ruleWith("host", "a/b"), "parameters.rules[0].host", "host"),
		Entry("rule methods", ruleWith("methods", list{"*", "GET"}), "parameters.rules[0].methods", "*"),
		Entry("rule paths", ruleWith("paths", list{"x"}), "parameters.rules[0].paths[0]", "/"),
		Entry("rule require", ruleWith("require", "s3cret"), "parameters.rules[0].require", "boolean"),
		Entry("unknown rule field", ruleWith("hosts", list{}), "parameters.rules[0].hosts", "unknown"),
		Entry("in, every place", ruleWith("in", list{
			object{"header": "X-Key"}, object{"header": "X-Key", "prefix": "Token "},
			object{"query": "key"}, object{"path": true}, object{"basic": object{"username": "me"}},
		}), "", ""),
		Entry("in empty", ruleWith("in", list{}), "parameters.rules[0].in", "empty"),
		Entry("in two places in one", ruleWith("in", list{object{"query": "k", "path": true}}), "parameters.rules[0].in[0]", "one of"),
		Entry("in no place", ruleWith("in", list{object{}}), "parameters.rules[0].in[0]", "one of"),
		Entry("in prefix only", ruleWith("in", list{object{"prefix": "x"}}), "parameters.rules[0].in[0]", "one of"),
		Entry("in prefix with query", ruleWith("in", list{object{"query": "k", "prefix": "x"}}), "parameters.rules[0].in[0].prefix", "header"),
		Entry("in unknown", ruleWith("in", list{object{"cookie": "k"}}), "parameters.rules[0].in[0].cookie", "unknown"),
		Entry("in path false", ruleWith("in", list{object{"path": false}}), "parameters.rules[0].in[0].path", "true"),
		Entry("in empty query", ruleWith("in", list{object{"query": ""}}), "parameters.rules[0].in[0].query", "empty"),
		Entry("in basic without username", ruleWith("in", list{object{"basic": object{}}}), "parameters.rules[0].in[0].basic.username", "required"),
		Entry("in basic unknown", ruleWith("in", list{object{"basic": object{"username": "u", "password": "s3cret"}}}), "parameters.rules[0].in[0].basic.password", "unknown"),
	)

	DescribeTable("are the only ones with the prefix core", func(ref, reason string) {
		_, err := evaluate(nil, binding(ref, nil))
		expectError(err, "b.yaml", "policy", reason)
	},
		Entry(nil, "core.http.nothing", "unknown core policy"),
		Entry(nil, "core", "unknown core policy"),
		Entry(nil, "core.http.bearer@v1.0.0", "version"),
	)

	Describe("core.render.secrets", func() {
		It("takes any names and literals, all secret", func() {
			b := binding(policy.RenderSecrets, object{"db-password": "env://P", "any name": "a literal", "port": 5432})
			b.Metadata = object{"k": "v"}
			r := mustEvaluate(nil, b)
			Expect(values(r.Parameters)).To(Equal(object{"db-password": secretValue, "any name": "a literal", "port": 5432}))
			Expect(secrets(r.Parameters)).To(Equal("any name db-password port"))
			Expect(r.Parameters[1].Pointer).To(Equal("env://P"))
			Expect(r.Parameters[0].Pointer).To(BeEmpty())
			Expect(r.Metadata).To(Equal(object{"k": "v"}))
		})

		It("refuses a pointer inside a list", func() {
			_, err := evaluate(nil, binding(policy.RenderSecrets, object{"x": list{"env://P"}}))
			expectError(err, "b.yaml", "parameters.x[0]", "pointer")
		})

		It("cannot be extended", func() {
			l := fakeLoader{"p.yaml": {Extends: policy.RenderSecrets}}
			_, err := evaluate(l, binding("./p.yaml", nil))
			expectError(err, "p.yaml", "extends", "cannot be extended")
		})
	})
})
