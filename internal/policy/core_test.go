package policy_test

import (
	"fmt"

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

func basicWith(username string) document.Binding {
	return binding("core.http.basic", object{"username": username, "password": "env://P", "hosts": list{"a.example.com"}})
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
			},
			"token",
		),
		Entry(nil,
			"core.http.basic",
			object{"username": "me", "password": "env://P", "hosts": list{"api.example.com"}},
			object{
				"username": "me", "password": secretValue, "hosts": list{"api.example.com"},
				"methods": list{"*"}, "paths": list{"/*"}, "require": true,
			},
			"password",
		),
		Entry(nil,
			"core.http.token",
			object{"token": "env://T", "rules": list{object{"host": "api.example.com"}}},
			object{
				"token": secretValue, "rules": list{rule(object{"host": "api.example.com"})},
			},
			"token",
		),
	)

	DescribeTable("fill the defaults of a rule", func(fields, want object) {
		fields["host"], want["host"] = "a.example.com", "a.example.com"
		r := mustEvaluate(nil, binding("core.http.token", object{"token": "env://T", "rules": list{fields}}))
		Expect(values(r.Parameters)["rules"]).To(Equal(list{rule(want)}))
	},
		Entry("all", object{}, object{}),
		Entry("next to given values", object{"methods": list{"GET"}, "paths": list{"/x"}, "require": false},
			object{"methods": list{"GET"}, "paths": list{"/x"}, "require": false}),
		Entry("the prefix of a given header, which is empty", object{"in": list{object{"header": "Authorization"}, object{"query": "k"}}},
			object{"in": list{object{"header": "Authorization", "prefix": ""}, object{"query": "k"}}}),
		Entry("not over a given prefix", object{"in": list{object{"header": "X-Key", "prefix": "Token "}}},
			object{"in": list{object{"header": "X-Key", "prefix": "Token "}}}),
		Entry("paths, where every place is an exact one", object{"in": list{object{"path": "/bot<token>/*"}, object{"path": "/file/bot<token>/*"}}},
			object{"paths": list{"/bot<token>/*", "/file/bot<token>/*"}, "in": list{object{"path": "/bot<token>/*"}, object{"path": "/file/bot<token>/*"}}}),
		Entry("paths, where the token can also be elsewhere", object{"in": list{object{"path": "/bot<token>/*"}, object{"query": "k"}}},
			object{"in": list{object{"path": "/bot<token>/*"}, object{"query": "k"}}}),
		Entry("paths, where the place is not known", object{"in": list{object{"path": true}}}, object{"in": list{object{"path": true}}}),
		Entry("not over given paths", object{"paths": list{"/bot<token>/getMe"}, "in": list{object{"path": "/bot<token>/*"}}},
			object{"paths": list{"/bot<token>/getMe"}, "in": list{object{"path": "/bot<token>/*"}}}),
	)

	It("fill the defaults of a rule that is still open in parts", func() {
		p := telegram()
		p.Parameters["rules"] = list{object{"host": "{{ .h }}"}, object{"host": "b.example.com", "in": list{object{"header": "{{ .h }}"}}}}
		d, err := describe(fakeLoader{"p.yaml": p}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(values(d.Fixed)["rules"]).To(Equal(list{
			rule(object{"host": "{{ .h }}"}),
			rule(object{"host": "b.example.com", "in": list{object{"header": "{{ .h }}", "prefix": ""}}}),
		}))
	})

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
		Entry("empty header", bearerWith("header", ""), "parameters.header", "header"),
		Entry("header with colon", bearerWith("header", "X-Key:"), "parameters.header", "header"),
		Entry("prefix of two lines", bearerWith("prefix", "a\r\nb"), "parameters.prefix", "line"),
		Entry("empty prefix", bearerWith("prefix", ""), "", ""),

		Entry("method with a star", bearerWith("methods", list{"GE*"}), "parameters.methods[0]", "method"),
		Entry("prefix with another line separator", bearerWith("prefix", "a\u2028b"), "parameters.prefix", "line"),
		Entry("prefix with a control character", bearerWith("prefix", "a\x1b"), "parameters.prefix", "line"),
		Entry("prefix that is not UTF-8", bearerWith("prefix", "a\xff"), "parameters.prefix", "line"),
		Entry("prefix with a tab", bearerWith("prefix", "a\tb"), "parameters.prefix", "line"),
		Entry("header of two lines", bearerWith("header", "X-A\r\nX-B"), "parameters.header", "header"),
		Entry("host of two lines", bearerWith("hosts", list{"a.example.com\nb"}), "parameters.hosts[0]", "host"),
		Entry("IP addresses", bearerWith("hosts", list{"192.0.2.1", "192.0.2.1:80", "2001:db8::1", "[2001:db8::1]:80"}), "", ""),
		Entry("IPv6 zone", bearerWith("hosts", list{"fe80::1%s3cret.example.com/x y"}), "parameters.hosts[0]", "zone"),
		Entry("IPv6 zone with port", bearerWith("hosts", list{"[fe80::1%eth0]:80"}), "parameters.hosts[0]", "zone"),
		Entry("IP address with port 0", bearerWith("hosts", list{"192.0.2.1:0"}), "parameters.hosts[0]", "host"),
		Entry("basic username", basicWith("me@example.com"), "", ""),
		Entry("basic username with a colon", basicWith("s3cret:x"), "parameters.username", "colon"),
		Entry("basic username of two lines", basicWith("s3cret\nx"), "parameters.username", "line"),

		Entry("rule IPv6 zone", ruleWith("host", "fe80::1%eth0"), "parameters.rules[0].host", "zone"),
		Entry("rule path with dots", ruleWith("paths", list{"/x/../*"}), "parameters.rules[0].paths[0]", ".."),
		Entry("in prefix of two lines", ruleWith("in", list{object{"header": "X-Key", "prefix": "a\nb"}}), "parameters.rules[0].in[0].prefix", "line"),
		Entry("in query of two lines", ruleWith("in", list{object{"query": "a\nb"}}), "parameters.rules[0].in[0].query", "line"),
		Entry("in basic username with a colon", ruleWith("in", list{object{"basic": object{"username": "s3cret:x"}}}), "parameters.rules[0].in[0].basic.username", "colon"),
		Entry("unknown odd rule field", ruleWith("s3cret value", 1), "parameters.rules[0]", "has a field with a wrong name"),
		Entry("unknown odd parameter", bearerWith("s3cret value", 1), "parameters", "has a field with a wrong name"),
		Entry("unknown parameter", bearerWith("hots", 1), "parameters.hots", "unknown variable"),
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

	DescribeTable("check the exact place of a token in the path", func(path any, reason string) {
		_, err := evaluate(nil, ruleWith("in", list{object{"path": path}}))
		if reason == "" {
			Expect(err).NotTo(HaveOccurred())
			return
		}
		expectError(err, "b.yaml", "parameters.rules[0].in[0].path", reason)
	},
		Entry(nil, "/bot<token>/*", ""),
		Entry(nil, "/<token>", ""),
		Entry(nil, "/<token>/*", ""),
		Entry(nil, "/a/x<token>y/b", ""),
		Entry(nil, "bot<token>/*", "start with /"),
		Entry(nil, "", "start with /"),
		Entry(nil, "/s3cret/*", "<token> exactly once"),
		Entry(nil, "/<TOKEN>/*", "<token> exactly once"),
		Entry(nil, "/<token>/<token>", "<token> exactly once"),
		Entry(nil, "/<token>/../x", ".."),
		Entry(nil, "/<token>*", "last part"),
		Entry(nil, "/<token>?x=1", "?"),
		Entry(nil, "/<token>//x", "//"),
		Entry(nil, false, "must be true or a path"),
		Entry(nil, 1, "must be true or a path"),
		Entry(nil, nil, "must be true or a path"),
		Entry(nil, list{"/<token>"}, "must be true or a path"),
		Entry(nil, object{"s3cret": 1}, "must be true or a path"),
	)

	DescribeTable("check an exact place that a binding completes", func(tenant, reason string) {
		p := telegram()
		p.Parameters["rules"] = list{object{"host": "a.example.com", "in": list{object{"path": "/{{ .tenant }}/<token>/*"}}}}
		r, err := evaluate(fakeLoader{"p.yaml": p}, binding("./p.yaml", object{"token": "env://T", "tenant": tenant}))
		if reason != "" {
			expectError(err, "p.yaml", "parameters.rules[0].in[0].path", reason)
			return
		}
		Expect(err).NotTo(HaveOccurred())
		path := "/" + tenant + "/<token>/*"
		Expect(values(r.Parameters)["rules"]).To(Equal(list{rule(object{"host": "a.example.com", "paths": list{path}, "in": list{object{"path": path}}})}))
	},
		Entry(nil, "eu", ""),
		Entry(nil, "<token>", "only a part"),
		Entry(nil, "..", ".."),
		Entry(nil, "*", "only a part"),
	)

	It("leave an exact place open that depends on an open variable", func() {
		p := telegram()
		p.Parameters["rules"] = list{object{"host": "a.example.com", "in": list{object{"path": "/{{ .tenant }}/<token>/*"}}}}
		d, err := describe(fakeLoader{"p.yaml": p}, nil)
		Expect(err).NotTo(HaveOccurred())
		path := "/{{ .tenant }}/<token>/*"
		Expect(values(d.Fixed)["rules"]).To(Equal(list{rule(object{"host": "a.example.com", "paths": list{path}, "in": list{object{"path": path}}})}))
	})

	DescribeTable("compare the exact place of a token with paths", func(place string, paths list, canMatch bool) {
		_, err := evaluate(nil, binding("core.http.token", object{"token": "env://T",
			"rules": list{object{"host": "a.example.com", "paths": paths, "in": list{object{"header": "X-Key"}, object{"path": place}}}}}))
		if canMatch {
			Expect(err).NotTo(HaveOccurred())
			return
		}
		expectError(err, "b.yaml", "parameters.rules[0].paths", "none can match in[1].path")
	},
		Entry(nil, "/bot<token>/*", list{"/*"}, true),
		Entry(nil, "/bot<token>/*", list{"/bot<token>/*"}, true),
		Entry(nil, "/bot<token>/*", list{"/bot<token>/getMe", "/other"}, true),
		Entry(nil, "/bot<token>/*", list{"/bot123/*"}, true),
		Entry(nil, "/a/<token>/b", list{"/a/*"}, true),
		Entry(nil, "/bot<token>/*", list{"/bot/*"}, false),
		Entry(nil, "/bot<token>/*", list{"/file/*", "/x"}, false),
		Entry(nil, "/bot<token>/x", list{"/bot<token>/y"}, false),
		Entry(nil, "/bot<token>", list{"/bot<token>/*"}, true),
		Entry(nil, "/bot<token>", list{"/bot<token>/x"}, false),
		Entry(nil, "/<token>.json", list{"/<token>.xml"}, false),
	)

	It("do not compare the exact place with paths that are not known", func() {
		p := telegram()
		p.Parameters["rules"] = list{object{"host": "a.example.com", "paths": list{"/x", "{{ .path }}"}, "in": list{object{"path": "/bot<token>/*"}}}}
		l := fakeLoader{"p.yaml": p}
		_, err := describe(l, nil)
		Expect(err).NotTo(HaveOccurred())
		_, err = describe(l, object{"path": "/y"})
		expectError(err, "p.yaml", "parameters.rules[0].paths", "none can match in[0].path")
	})

	// The value is the whole path; for one that fills a part see fill_test.go.
	DescribeTable("check a path that a binding completes", func(sub, reason string) {
		l := fakeLoader{"p.yaml": bearer(nil, object{"paths": list{"{{ .sub }}"}})}
		_, err := evaluate(l, binding("./p.yaml", object{"token": "env://T", "sub": "/api/v1/" + sub}))
		if reason == "" {
			Expect(err).NotTo(HaveOccurred())
			return
		}
		expectError(err, "b.yaml", "parameters.sub", reason)
		Expect(err.Error()).NotTo(ContainSubstring("/api/v1/"))
	},
		func(sub, _ string) string { return fmt.Sprintf("%q", sub) },
		Entry(nil, "x", ""),
		Entry(nil, "x/*", ""),
		Entry(nil, "*", ""),
		Entry(nil, "x/", ""),
		Entry(nil, "", ""),
		Entry(nil, "x.y/..z/...", ""),
		Entry(nil, "bot0:a@b/~x;v=1,(2)!$&'+=", ""),
		Entry(nil, "a%20b%3F%23%C3%BC", ""),
		Entry(nil, "../*", ".."),
		Entry(nil, "..", ".."),
		Entry(nil, "x/../../admin", ".."),
		Entry(nil, ".", ".."),
		Entry(nil, "./x", ".."),
		Entry(nil, "%2e%2e/*", ".."),
		Entry(nil, "%2E%2e", ".."),
		Entry(nil, ".%2E/x", ".."),
		Entry(nil, "%2e/x", ".."),
		Entry(nil, "%252e%252E/x", ".."),
		Entry(nil, "..;v=1/x", ".."),
		Entry(nil, "a%2fb", "slash"),
		Entry(nil, "a%2Fb", "slash"),
		Entry(nil, "a%5cb", "slash"),
		Entry(nil, "a%5Cb", "slash"),
		Entry(nil, "a%252fb", "slash"),
		Entry(nil, `..\x`, "slash"),
		Entry(nil, "x?y=1", "?"),
		Entry(nil, "x#z", "#"),
		Entry(nil, "a b", "whitespace"),
		Entry(nil, "a\tb", "whitespace"),
		Entry(nil, "a\nb", "whitespace"),
		Entry(nil, "a\u00a0b", "whitespace"),
		Entry(nil, "a\u2028b", "whitespace"),
		Entry(nil, "a\x00b", "whitespace"),
		Entry(nil, "a\x7fb", "whitespace"),
		Entry(nil, "a\xffb", "UTF-8"),
		Entry(nil, "a%0ab", "control"),
		Entry(nil, "a%00b", "control"),
		Entry(nil, "a%", "percent"),
		Entry(nil, "a%2", "percent"),
		Entry(nil, "a%zz", "percent"),
		Entry(nil, "a%ffb", "UTF-8"),
		Entry(nil, "/x", "//"),
		Entry(nil, "x//*", "//"),
		Entry(nil, "x*", "*"),
		Entry(nil, "*/x", "*"),
		Entry(nil, "x/%2A", "*"),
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
			Expect(r.Metadata).To(Equal(object{"k": "v"}))
		})

		It("refuses a pointer inside a list", func() {
			_, err := evaluate(nil, binding(policy.RenderSecrets, object{"x": list{"env://P"}}))
			expectError(err, "b.yaml", "parameters.x[0]", "pointer")
		})

		It("hides an odd name of a value with a problem", func() {
			_, err := evaluate(nil, binding(policy.RenderSecrets, object{"s3cret value": nil}))
			expectError(err, "b.yaml", "parameters.(hidden)", "null")
			_, err = evaluate(nil, binding(policy.RenderSecrets, object{"x": object{"s3cret value": list{"env://P"}}}))
			expectError(err, "b.yaml", "parameters.x.(hidden)[0]", "pointer")
		})

		It("cannot be extended", func() {
			l := fakeLoader{"p.yaml": {Extends: policy.RenderSecrets}}
			_, err := evaluate(l, binding("./p.yaml", nil))
			expectError(err, "p.yaml", "extends", "cannot be extended")
		})
	})
})
