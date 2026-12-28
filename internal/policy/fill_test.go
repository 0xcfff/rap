package policy_test

import (
	"context"
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

var _ = Describe("a variable that fills only a part of a host or path", func() {
	// The places where a policy can write a host or a path.
	database := func(host string) *document.Policy {
		return &document.Policy{Extends: "core.db.postgres", Parameters: object{
			"host": host, "database": "crm", "username": "app", "password": `{{ var "password" }}`,
		}}
	}
	ruleOf := func(fields object) *document.Policy {
		p := telegram()
		p.Parameters["rules"] = list{fields}
		return p
	}
	fill := func(p *document.Policy, value any) error {
		b := binding("./p.yaml", object{"x": value})
		if p.Extends == "core.db.postgres" {
			b.Parameters["password"] = "env://P"
		} else {
			b.Parameters["token"] = "env://T"
		}
		_, err := evaluate(fakeLoader{"p.yaml": p}, b)
		return err
	}
	const (
		host = "x fills only a part of this host, so its value can have only letters, digits, '-', '_' and '.', and no '..'"
		path = "x fills only a part of this path, so its value cannot have /, \\, *, ?, #, <, > or an incomplete %, not even encoded"
	)

	DescribeTable("cannot add another host or port", func(value string) {
		for field, p := range map[string]*document.Policy{
			"parameters.host":          database("{{ .x }}.db.example.com"),
			"parameters.hosts[0]":      bearer(nil, object{"hosts": list{"{{ .x }}.example.com"}}),
			"parameters.rules[0].host": ruleOf(object{"host": "{{ .x }}.example.com"}),
		} {
			expectError(fill(p, value), "p.yaml", field, host)
		}
	},
		func(value string) string { return fmt.Sprintf("%q", value) },
		Entry(nil, "s3cret.example.net,x"),
		Entry(nil, "s3cret.example.net:5432"),
		Entry(nil, "s3cret.example.net/"),
		Entry(nil, "/tmp/s3cret"),
		Entry(nil, "@s3cret"),
		Entry(nil, "s3cret@evil.example.net"),
		Entry(nil, "s3cret.example.net?"),
		Entry(nil, "s3cret.example.net#"),
		Entry(nil, "s3cret%2cx"),
		Entry(nil, "s3cret host=evil"),
		Entry(nil, "s3cret\nx"),
		Entry(nil, "[::1]"),
		Entry(nil, "*"),
		Entry(nil, "a..b"),
	)

	DescribeTable("cannot add a part, a wildcard, a query or a fragment to a path", func(value string) {
		for field, p := range map[string]*document.Policy{
			"parameters.paths[0]":            bearer(nil, object{"paths": list{"/v1/tenants/{{ .x }}"}}),
			"parameters.rules[0].paths[0]":   ruleOf(object{"host": "a.example.com", "paths": list{"/v1/{{ .x }}"}}),
			"parameters.rules[0].in[0].path": ruleOf(object{"host": "a.example.com", "in": list{object{"path": "/<token>/{{ .x }}"}}}),
			"parameters.rules[0].paths[1]":   ruleOf(object{"host": "a.example.com", "paths": list{"/b", "/v1/a-{{ .x }}/*"}}),
			"parameters.rules[0].in[1].path": ruleOf(object{"host": "a.example.com", "in": list{object{"query": "k"}, object{"path": "/{{ .x }}<token>/*"}}}),
		} {
			expectError(fill(p, value), "p.yaml", field, path)
		}
	},
		func(value string) string { return fmt.Sprintf("%q", value) },
		Entry(nil, "*"),
		Entry(nil, "s3cret/*"),
		Entry(nil, "s3cret/x"),
		Entry(nil, "../s3cret"),
		Entry(nil, `s3cret\x`),
		Entry(nil, "s3cret?a=b"),
		Entry(nil, "s3cret#a"),
		Entry(nil, "<token>"),
		Entry(nil, "s3cret%2Fx"),
		Entry(nil, "s3cret%5cx"),
		Entry(nil, "%2A"),
		Entry(nil, "s3cret%3Fa"),
		Entry(nil, "s3cret%23a"),
		Entry(nil, "s3cret%253Fa"),
		Entry(nil, "s3cret%"),
		Entry(nil, "s3cret%3"),
		Entry(nil, "s3cret%25"),
		Entry(nil, "s3cret%25zz%252Fx"),
	)

	DescribeTable("cannot have a character that becomes a dot or slash", func(value string) {
		expectError(fill(bearer(nil, object{"paths": list{"/v1/{{ .x }}"}}), value), "p.yaml", "parameters.paths[0]",
			"x fills only a part of this path, so its value cannot have a character that some servers read as '.', '/' or '\\', such as a fullwidth one")
		expectError(fill(bearer(nil, object{"hosts": list{"{{ .x }}.example.com"}}), value), "p.yaml", "parameters.hosts[0]", host)
	},
		func(value string) string { return fmt.Sprintf("%+q", value) },
		Entry(nil, "s3cret\uff0fx"),
		Entry(nil, "\uff0e\uff0e"),
		Entry(nil, "s3cret\uff3cx"),
		Entry(nil, "\u2025"),
		Entry(nil, "\u2100"),
		Entry(nil, "s3cret%EF%BC%8Fx"),
		Entry(nil, "s3cret%25EF%25BC%258Fx"),
	)

	It("cannot be empty, unless the policy itself says so with a default", func() {
		const reason = "x fills only a part of this %s, so its value must not be empty; only a default in the policy with this %[1]s can be"
		for field, p := range map[string]*document.Policy{
			"host":     database("db{{ .x }}"),
			"hosts[0]": bearer(nil, object{"hosts": list{"a{{ .x }}.example.com"}}),
			"paths[0]": bearer(nil, object{"paths": list{"/v1/tenants{{ .x }}/*"}}),
		} {
			kind := "host"
			if field == "paths[0]" {
				kind = "path"
			}
			expectError(fill(p, ""), "p.yaml", "parameters."+field, fmt.Sprintf(reason, kind))
		}
		base := func() *document.Policy {
			return bearer(map[string]document.Var{"x": defaultVar("")}, object{"paths": list{"/v1/tenants{{ .x }}/*"}})
		}
		with := func(p *document.Policy, params object) error {
			params["token"] = "env://T"
			_, err := evaluate(fakeLoader{"base.yaml": base(), "p.yaml": p}, binding("./p.yaml", params))
			return err
		}
		Expect(with(base(), object{})).To(Succeed())
		expectError(with(base(), object{"x": ""}), "p.yaml", "parameters.paths[0]", fmt.Sprintf(reason, "path"))
		token := `{{ var "token" }}`
		Expect(with(&document.Policy{Extends: "./base.yaml", Parameters: object{"token": token}}, object{})).To(Succeed(), "sealed")
		Expect(with(&document.Policy{Extends: "./base.yaml", Parameters: object{"token": token, "x": `{{ var "x" }}`}}, object{})).To(Succeed(), "passed on")
		expectError(with(&document.Policy{Extends: "./base.yaml", Parameters: object{"token": token, "x": ""}}, object{}), "base.yaml", "parameters.paths[0]", fmt.Sprintf(reason, "path"))
		expectError(with(&document.Policy{Extends: "./base.yaml", Vars: map[string]document.Var{"x": defaultVar("")}, Parameters: object{"token": token, "x": "{{ .x }}"}}, object{}),
			"base.yaml", "parameters.paths[0]", fmt.Sprintf(reason, "path"))
		Expect(with(&document.Policy{Extends: "./base.yaml", Vars: map[string]document.Var{"y": defaultVar("")}, Parameters: object{"token": token, "x": "/eu{{ .y }}"}}, object{})).NotTo(Succeed(), "a slash")
		Expect(with(&document.Policy{Extends: "./base.yaml", Vars: map[string]document.Var{"y": defaultVar("")}, Parameters: object{"token": token, "x": "-eu{{ .y }}"}}, object{})).To(Succeed(), "its own text around its own default")
		expectError(with(&document.Policy{Extends: "./base.yaml", Vars: map[string]document.Var{"y": defaultVar(""), "z": defaultVar("")}, Parameters: object{"token": token, "x": "{{ .y }}{{ .z }}"}}, object{}),
			"base.yaml", "parameters.paths[0]", fmt.Sprintf(strings.Replace(reason, "x", "y", 1), "path"))
	})

	DescribeTable("cannot have a dot at the end of a host", func(policyHost, value string) {
		const reason = "x is at the end of this host, so its value must not have a '.', which could change the domain"
		expectError(fill(database(policyHost), value), "p.yaml", "parameters.host", reason)
		if !strings.Contains(policyHost, ",") {
			expectError(fill(bearer(nil, object{"hosts": list{policyHost}}), value), "p.yaml", "parameters.hosts[0]", reason)
		}
	},
		Entry(nil, "db{{ .x }}", "1.s3cret.example.net"),
		Entry(nil, "db.{{ .x }}", "example.com"),
		Entry(nil, "10.0.0.{{ .x }}", "1.s3cret"),
		Entry(nil, "db-{{ .x }}:5432", "s3cret.net"),
		Entry(nil, "{{ .x }}-db", "s3cret.net"),
		Entry(nil, "db{{ .x }},db2.example.com", "s3cret.net"),
	)

	It("cannot hide a dot before another variable at the end", func() {
		p := bearer(nil, object{"hosts": list{"db{{ .x }}{{ .y }}"}})
		_, err := evaluate(fakeLoader{"p.yaml": p}, binding("./p.yaml", object{"token": "env://T", "x": ".evil.ex", "y": "ample"}))
		expectError(err, "p.yaml", "parameters.hosts[0]", "x is at the end of this host")
	})

	It("cannot make a part that leads up, alone or together with another", func() {
		for _, value := range []string{".", "..", "%2e", "%2E."} {
			expectError(fill(bearer(nil, object{"paths": list{"/v1/{{ .x }}/*"}}), value), "p.yaml", "parameters.paths[0]", "parts . and ..")
		}
		expectError(fill(bearer(nil, object{"paths": list{"/v1/.{{ .x }}/*"}}), "."), "p.yaml", "parameters.paths[0]", "parts . and ..")
		for policyHost, value := range map[string]string{"/var/run/{{ .x }}": ".", "/var/run/.{{ .x }}": ".", "/var/run/{{ .x }}.,db": "."} {
			expectError(fill(database(policyHost), value), "p.yaml", "parameters.host", "must not make the parts . and ..")
		}
	})

	DescribeTable("can have everything else", func(p *document.Policy, value any) {
		Expect(fill(p, value)).To(Succeed())
	},
		Entry("a name", database("{{ .x }}.db.example.com"), "eu-1.shard_2"),
		Entry("the last part of a host", database("db.{{ .x }}"), "example"),
		Entry("dots before the domain of the policy", database("{{ .x }}.example.com:5433"), "a.b"),
		Entry("dots in the name of a socket folder", database("/var/run/{{ .x }}"), "pg.1"),
		Entry("the name of a socket folder", database("/var/run/{{ .x }}"), "pg-1"),
		Entry("a port after the colon of the policy", bearer(map[string]document.Var{"x": {Type: document.Number}}, object{"hosts": list{"a.example.com:{{ .x }}"}}), 8443),
		Entry("a part of a path", bearer(nil, object{"paths": list{"/v1/{{ .x }}/*"}}), "bot0:a@b~x;v=1,(2)!$&'+=.y"),
		Entry("encoded characters", bearer(nil, object{"paths": list{"/v1/{{ .x }}"}}), "a%20b%C3%BC"),
		Entry("an encoded percent sign", bearer(nil, object{"paths": list{"/v1/{{ .x }}"}}), "50%25off"),
	)

	DescribeTable("can have anything if it is the whole value", func(p *document.Policy, value any) {
		Expect(fill(p, value)).To(Succeed())
	},
		Entry("the host of a database", database("{{ .x }}"), "/tmp,db1:5433,[::1]:5434"),
		Entry("a host", bearer(nil, object{"hosts": list{"{{ .x }}"}}), "evil.example.net:8443"),
		Entry("a path", bearer(nil, object{"paths": list{"{{ .x }}"}}), "/a/b/*"),
		Entry("the exact place", ruleOf(object{"host": "a.example.com", "in": list{object{"path": "{{ .x }}"}}}), "/a/<token>/*"),
		Entry("the list of paths", bearer(map[string]document.Var{"x": {Type: document.List}}, object{"paths": "{{ .x }}"}), list{"/*"}),
	)

	It("is held to this through every level of a chain, and what a policy writes around it is not", func() {
		l := fakeLoader{
			"base.yaml": database("{{ .host }}"),
			"p.yaml": {Extends: "./base.yaml", Parameters: object{
				"host": "{{ .x }}.example.com,{{ .y }}.example.com:5433", "password": `{{ var "password" }}`,
			}},
			"part.yaml": database("{{ .x }}.example.com"),
			"q.yaml":    {Extends: "./part.yaml", Parameters: object{"x": "{{ .z }}.a,b", "password": `{{ var "password" }}`}},
			"r.yaml":    {Extends: "./part.yaml", Parameters: object{"x": "{{ .z }}", "password": `{{ var "password" }}`}},
		}
		with := func(ref string, params object) error {
			params["password"] = "env://P"
			_, err := evaluate(l, binding(ref, params))
			return err
		}
		Expect(with("./p.yaml", object{"x": "a", "y": "b"})).To(Succeed())
		expectError(with("./p.yaml", object{"x": "a", "y": "s3cret,b"}), "p.yaml", "parameters.host", "y fills only a part of this host")
		expectError(with("./q.yaml", object{"z": "a"}), "part.yaml", "parameters.host", "x fills only a part of this host")
		expectError(with("./r.yaml", object{"z": "s3cret,b"}), "part.yaml", "parameters.host", "z fills only a part of this host")
	})

	It("is checked in a default, beside a value that is not known, and when it comes from a pointer", func() {
		l := fakeLoader{"p.yaml": bearer(map[string]document.Var{"x": defaultVar("a/b")}, object{"paths": list{"/{{ .x }}"}})}
		_, err := describe(l, nil)
		expectError(err, "p.yaml", "parameters.paths[0]", "x fills only a part of this path")

		p := bearer(nil, object{"paths": list{"/{{ .x }}/{{ .y }}"}})
		_, err = describe(fakeLoader{"p.yaml": p}, object{"x": "*"})
		expectError(err, "p.yaml", "parameters.paths[0]", "x fills only a part of this path")
		read := func(value any) error {
			_, err := policy.NewEvaluator(fakeLoader{"p.yaml": p}).Evaluate(context.Background(),
				binding("./p.yaml", object{"token": "env://T", "x": "env://X", "y": "b"}), &fakePointers{values: map[string]any{"env://X": value}})
			return err
		}
		expectError(read("s3cret/*"), "p.yaml", "parameters.paths[0]", "x fills only a part of this path")
		Expect(read(policy.StandIn{Value: "<env://X>"})).To(Succeed())
	})

	It("is checked in a profile too", func() {
		e := policy.NewEvaluator(fakeLoader{"p.yaml": database("{{ .x }}.example.com")})
		_, err := e.EvaluateFilled(context.Background(), binding("./p.yaml", nil), []policy.Filled{
			{Name: "x", Value: "s3cret,b"}, {Name: "password", Value: "p", Secret: true},
		}, policy.RequireAll)
		expectError(err, "p.yaml", "parameters.host", "x fills only a part of this host")
	})
})
