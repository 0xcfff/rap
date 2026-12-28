package cli_test

import (
	"maps"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const legend = "Inputs                          r = required, s = secret\n"

// The policies and outputs that the user chose the layout with.
var layoutPolicies = map[string]string{
	"policies/crm-base.yaml": policyHead + `id: crm.base
extends: core.http.token
vars:
  tenant: { type: string }
  methods: { type: list, default: ["*"] }
  timeoutNote: { default: "none" }
parameters:
  token: '{{ var "token" }}'
  rules:
    - host: "{{ .tenant }}.crm.example"
      methods: "{{ .methods }}"
      paths: ["/api/v2/*"]
      in: [{ header: X-Api-Key }]
    - host: files.crm.example
      methods: [GET]
      paths: ["/{{ .tenant }}/*"]
      in: [{ query: access_token }]
    - host: auth.crm.example
      methods: [POST]
      paths: ["/token", "/revoke"]
      in: [{ basic: { username: "{{ .tenant }}" } }]
    - host: hooks.crm.example
      require: false
      in: [{ path: true }, { header: Authorization, prefix: "Token " }]
`,
	"policies/crm-readonly.yaml": policyHead + `id: crm.readonly
title: CRM, read only
extends: ./crm-base.yaml
vars:
  tenant: { default: main }
parameters:
  token: '{{ var "token" }}'
  tenant: "{{ .tenant }}"
  methods: [GET, HEAD]
`,
	"policies/reporting-api.yaml": policyHead + `id: reporting.api
title: Reporting API
extends: core.http.bearer
vars:
  region: { default: eu }
  projects: { type: list }
  methods: { default: [GET, POST] }
parameters:
  token: "{{ .account }}.{{ .key }}"
  hosts: ["reports-{{ .region }}.example", "archive.example:8443"]
  header: X-Report-Key
  prefix: ""
  methods: "{{ .methods }}"
  paths: "{{ .projects }}"
`,
	"policies/db-readonly.yaml": policyHead + `id: warehouse.readonly
title: Data warehouse, read only
extends: core.db.postgres
parameters:
  host: "{{ .cluster }}.db.example"
  database: '{{ var "database" }}'
  username: "{{ .cluster }}_reader"
  password: '{{ var "password" }}'
`,
}

var _ = Describe("show", func() {
	DescribeTable("prints a policy in the chosen layout", func(file, want string) {
		write(layoutPolicies)
		Expect(succeed("show", "./policies/"+file)).To(Equal(want))
	},
		Entry("several rules", "crm-readonly.yaml", `CRM, read only  [crm.readonly]
./policies/crm-readonly.yaml -> ./crm-base.yaml -> core.http.token

Inputs                          r = required, s = secret
  token   [rs]  string
  tenant  [--]  string  (default=main)

Rules
  1. GET|HEAD https://<tenant>.crm.example/api/v2/*
       X-Api-Key: <token>

  2. GET https://files.crm.example/<tenant>/*?access_token=<token>

  3. POST https://auth.crm.example/token
          https://auth.crm.example/revoke
       Authorization: Basic base64(<tenant>:<token>)

  4. ANY https://hooks.crm.example/*
       <token> in the path
       or Authorization: Token <token>
       or no token
`),
		Entry("a bearer token of two parts", "reporting-api.yaml", `Reporting API  [reporting.api]
./policies/reporting-api.yaml -> core.http.bearer

Inputs                          r = required, s = secret
  account   [rs]  string
  key       [rs]  string
  projects  [r-]  list
  methods   [--]  list    (default=GET, POST)
  region    [--]  string  (default=eu)

Rules
  1. <methods> https://reports-<region>.example<projects>
               https://archive.example:8443<projects>
       X-Report-Key: <account>.<key>
`),
		Entry("a database", "db-readonly.yaml", `Data warehouse, read only  [warehouse.readonly]
./policies/db-readonly.yaml -> core.db.postgres

Inputs                          r = required, s = secret
  cluster   [r-]  string
  database  [r-]  string
  password  [rs]  string

Rules
  1. postgres://<cluster>_reader:<password>@<cluster>.db.example:5432/<database>
       sslmode: verify-full
`),
	)

	It("prints bindings in the chosen layout", func() {
		files := maps.Clone(layoutPolicies)
		files["b.yaml"] = bindingsHead +
			"  - { id: crm, policy: ./policies/crm-readonly.yaml, parameters: { token: env://CRM_TOKEN } }\n" +
			"  - { id: warehouse, policy: ./policies/db-readonly.yaml, parameters: { cluster: wh1, database: sales, password: env://P } }\n" +
			"  - { id: agent-secrets, policy: core.render.secrets, parameters: { sessionKey: env://K, adminUser: s3cret } }\n"
		write(files)
		Expect(succeed("show", "--bindings", "b.yaml")).To(Equal(`crm: CRM, read only  [crm.readonly]
  1. GET|HEAD https://main.crm.example/api/v2/*
       X-Api-Key: <token>
  2. GET https://files.crm.example/main/*?access_token=<token>
  3. POST https://auth.crm.example/token
          https://auth.crm.example/revoke
       Authorization: Basic base64(main:<token>)
  4. ANY https://hooks.crm.example/*
       <token> in the path
       or Authorization: Token <token>
       or no token

warehouse: Data warehouse, read only  [warehouse.readonly]
  1. postgres://wh1_reader:<password>@wh1.db.example:5432/sales
       sslmode: verify-full

agent-secrets: core.render.secrets
  adminUser   [-s]
  sessionKey  [-s]
`))
	})

	It("prints what a policy needs, without a title only its ID", func() {
		write(map[string]string{"policies/telegram.yaml": telegramPolicy})
		Expect(succeed("show", "./policies/telegram.yaml")).To(Equal(`telegram
./policies/telegram.yaml -> core.http.token

` + legend + `  token  [rs]  string

Rules
  1. ANY https://api.telegram.org/*
       <token> in the path
`))
	})

	It("tries a policy with --set and hides the secret", func() {
		write(map[string]string{"policies/crm.yaml": policyHead + "id: p\n" +
			"extends: core.http.bearer\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: ['{{ .tenant }}.example.com']\n"})
		Expect(succeed("show", "./policies/crm.yaml", "--set", "token=s3cret", "--set", "tenant=eu")).To(Equal(`p
./policies/crm.yaml -> core.http.bearer

Rules
  1. ANY https://eu.example.com/*
       Authorization: Bearer <token>
`))
	})

	It("prints every case of a policy of three levels", func() {
		write(threeLevels)
		Expect(succeed("show", "./leaf.yaml")).To(HaveSuffix(`
./leaf.yaml -> ./middle.yaml -> core.http.bearer

` + legend + `  apiKey   [rs]  string
  team     [r-]  number
  methods  [--]  list    (default=GET)

Rules
  1. <methods> https://team-<team>.example.com/*
       X-Key: Bearer <apiKey>
`))
	})

	It("prints a core policy with only its name and all its variables in the rule", func() {
		Expect(succeed("show", "core.http.bearer")).To(Equal(`core.http.bearer

` + legend + `  hosts    [r-]  list
  token    [rs]  string
  header   [--]  string   (default=Authorization)
  methods  [--]  list     (default=*)
  paths    [--]  list     (default=/*)
  prefix   [--]  string   (default="Bearer ")
  require  [--]  boolean  (default=true)

Rules
  1. <methods> https://<hosts><paths>
       <header>: <prefix><token>
       or no token if <require> is false
`))
		Expect(succeed("show", "core.http.basic")).To(HaveSuffix(`
Rules
  1. <methods> https://<hosts><paths>
       Authorization: Basic base64(<username>:<password>)
       or no token if <require> is false
`))
		Expect(succeed("show", "core.http.token")).To(HaveSuffix("\nRules\n  1. <rules>\n"))
	})

	It("lists the names in core.render.secrets, and never a value", func() {
		Expect(succeed("show", "core.render.secrets")).To(Equal("core.render.secrets\n\n" + legend + "  any name  [-s]\n"))
		Expect(succeed("show", "core.render.secrets", "--set", "key=s3cret", "--set", "a=s3cret")).To(Equal(
			"core.render.secrets\n\nSecrets\n  a    [-s]\n  key  [-s]\n"))
		write(map[string]string{"b.yaml": bindingHead + "id: later\npolicy: core.render.secrets\nresolve: partial\n"})
		Expect(succeed("show", "--bindings", "b.yaml")).To(Equal("later: core.render.secrets\n  no secrets\n"))
	})

	It("prints a partial binding with what is still open", func() {
		write(map[string]string{"a.yaml": bindingHead +
			"id: api\npolicy: core.http.bearer\nresolve: partial\nparameters: { hosts: [a.example.com, b.example.com], header: env://H, require: env://R }\n"})
		Expect(succeed("show", "--bindings", "a.yaml")).To(Equal(`api: core.http.bearer
  ` + legend + `    token    [rs]  string
    methods  [--]  list    (default=*)
    paths    [--]  list    (default=/*)
    prefix   [--]  string  (default="Bearer ")
  1. <methods> https://a.example.com<paths>
               https://b.example.com<paths>
       <env://H>: <prefix><token>
       or no token if <env://R> is false
`))
	})

	// rules prints a policy for core.http.token with these rules.
	rules := func(yaml string, args ...string) string {
		GinkgoHelper()
		write(map[string]string{"p.yaml": policyHead + "id: p\nextends: core.http.token\n" +
			"parameters:\n  token: '{{ .a }}.{{ .b }}'\n  rules:\n" + yaml})
		_, after, found := strings.Cut(succeed(append([]string{"show", "./p.yaml"}, args...)...), "\nRules\n")
		Expect(found).To(BeTrue())
		return after
	}

	DescribeTable("describes a rule", func(rule, want string) {
		Expect(rules("    - " + rule + "\n")).To(Equal(want))
	},
		Entry("with defaults", "host: a.example.com", "  1. ANY https://a.example.com/*\n       Authorization: Bearer <a>.<b>\n"),
		Entry("with every place", "{ host: a.example.com, require: false, in: [{ header: X-Key }, { header: Authorization, prefix: 'token ' }, { query: key }, { path: true }, { path: '/x/<token>' }, { basic: { username: me } }] }",
			`  1. ANY https://a.example.com/*
       X-Key: <a>.<b>
       or Authorization: token <a>.<b>
       or ?key=<a>.<b>
       or <a>.<b> in the path
       or <a>.<b> in the path /x/<a>.<b>
       or Authorization: Basic base64(me:<a>.<b>)
       or no token
`),
		Entry("with an exact place", "{ host: a.example.com, in: [{ path: '/bot<token>/*' }] }", "  1. ANY https://a.example.com/bot<a>.<b>/*\n"),
		Entry("with an exact place and any path", "{ host: a.example.com, paths: [/*], in: [{ path: '/bot<token>/*' }] }", "  1. ANY https://a.example.com/*\n       <a>.<b> in the path /bot<a>.<b>/*\n"),
		Entry("with an exact place, any path and no need for a token", "{ host: a.example.com, paths: [/*], require: false, in: [{ path: '/bot<token>/*' }] }",
			"  1. ANY https://a.example.com/*\n       <a>.<b> in the path /bot<a>.<b>/*\n       or no token\n"),
		Entry("with an exact place and no need for a token", "{ host: a.example.com, require: false, in: [{ path: '/bot<token>/*' }] }",
			"  1. ANY https://a.example.com/bot<a>.<b>/*\n       or no token\n"),
		Entry("with narrower paths than the exact place", "{ host: a.example.com, methods: [GET], paths: ['/bot<token>/a', '/bot<token>/b/*'], in: [{ path: '/bot<token>/*' }] }",
			"  1. GET https://a.example.com/bot<a>.<b>/a\n         https://a.example.com/bot<a>.<b>/b/*\n"),
		Entry("with wider paths than the exact place", "{ host: a.example.com, paths: ['/bot<token>/*'], in: [{ path: '/bot<token>/a' }] }",
			"  1. ANY https://a.example.com/bot<a>.<b>/*\n       <a>.<b> in the path /bot<a>.<b>/a\n"),
		Entry("with several exact places", "{ host: a.example.com, in: [{ path: '/{{ .t }}/<token>/*' }, { path: '/<token>' }] }",
			"  1. ANY https://a.example.com/<t>/<a>.<b>/*\n         https://a.example.com/<a>.<b>\n"),
		Entry("with open variables", "{ host: '{{ .h }}', in: [{ path: '{{ .p }}' }] }",
			"  1. ANY https://<h><p>\n       <a>.<b> in the path <p>\n"),
		Entry("with open places", "{ host: a.example.com, in: ['{{ .p }}'], require: '{{ .r }}' }",
			"  1. ANY https://a.example.com/*\n       <a>.<b> in <p>\n       or no token if <r> is false\n"),
		Entry("with an IPv6 address", "{ host: '2001:db8::1' }", "  1. ANY https://[2001:db8::1]/*\n       Authorization: Bearer <a>.<b>\n"),
		Entry("with texts that would be hard to see", "{ host: a.example.com, in: [{ basic: { username: '' } }, { header: X-Key, prefix: ' x' }, { query: 'a&b =c' }] }",
			"  1. ANY https://a.example.com/*\n       Authorization: Basic base64(\"\":<a>.<b>)\n       or X-Key: \" x\"<a>.<b>\n       or ?a%26b%20%3Dc=<a>.<b>\n"),
		Entry("with no more than a variable", "'{{ .r }}'", "  1. <r>\n"),
	)

	It("aligns ten rules and more", func() {
		out := rules(strings.Repeat("    - { host: a.example.com, in: [{ query: k }] }\n", 9) + "    - host: b.example.com\n")
		Expect(out).To(And(HavePrefix("   1. ANY https://a.example.com/*?k=<a>.<b>\n\n   2. ANY "),
			HaveSuffix("\n\n  10. ANY https://b.example.com/*\n        Authorization: Bearer <a>.<b>\n")))
	})

	It("keeps a value from outside that looks like an expression", func() {
		Expect(rules("    - { host: a.example.com, in: [{ basic: { username: '{{ .user }}' } }] }\n", "--set", "user={{ .other }}")).To(
			HaveSuffix("base64({{ .other }}:<a>.<b>)\n"))
	})

	DescribeTable("shows a default clearly", func(vars, want string) {
		write(map[string]string{"p.yaml": policyHead + "id: p\nextends: core.http.bearer\nvars: { x: { default: " + vars + " } }\n" +
			"parameters: { token: '{{ .t }}', hosts: [a.example.com] }\n"})
		Expect(succeed("show", "./p.yaml")).To(ContainSubstring("  (default=" + want + ")\n"))
	},
		Entry("an empty text", `""`, `""`),
		Entry("a text with outer spaces", `" a "`, `" a "`),
		Entry("a number", "1.5", "1.5"),
		Entry("an empty list", "[]", "[]"),
		Entry("a list", `[a, "b,c", "", 1]`, `a, "b,c", "", 1`),
		Entry("an object", "{ a: [1] }", `{"a":[1]}`),
	)

	DescribeTable("prints a database as a URL", func(parameters, want string) {
		write(map[string]string{"b.yaml": bindingHead + "id: db\npolicy: core.db.postgres\nparameters: { password: env://P, username: app, database: crm, " + parameters + " }\n"})
		Expect(succeed("show", "--bindings", "b.yaml")).To(Equal("db: core.db.postgres\n  1. " + want + "\n       sslmode: verify-full\n"))
	},
		Entry("a port behind a pointer", "host: db.example.com, port: env://PORT", "postgres://app:<password>@db.example.com:<env://PORT>/crm"),
		Entry("a host behind a pointer", "host: 'env://A,B'", "postgres://app:<password>@<env://A,B>:5432/crm"),
		Entry("an IPv6 address", "host: '2001:db8::1'", "postgres://app:<password>@[2001:db8::1]:5432/crm"),
		Entry("a list", "host: 'db1:5433,db2,[::1]:5434'", "postgres://app:<password>@db1:5433,db2:5432,[::1]:5434/crm"),
		Entry("a socket", "host: /var/run/postgresql", "postgres://app:<password>@/crm?host=/var/run/postgresql&port=5432"),
		Entry("a socket in a list", "host: '/tmp:5433,db2'", "postgres://app:<password>@/crm?host=/tmp,db2&port=5433,5432"),
		Entry("no host", "host: ''", "postgres://app:<password>@/crm?host=&port=5432"),
	)

	It("writes characters in a database URL so that its parts stay clear", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: db\npolicy: core.db.postgres\nparameters: { password: env://P, username: 'a:b@c', database: 'x/y?z 1', host: h }\n"})
		Expect(succeed("show", "--bindings", "b.yaml")).To(ContainSubstring("postgres://a%3Ab%40c:<password>@h:5432/x%2Fy%3Fz%201\n"))
	})

	Describe("a parameter that comes from open variables", func() {
		const report = policyHead + `id: report
extends: core.http.bearer
vars: { projects: { type: list }, methods: { default: [GET] }, region: { default: eu } }
parameters:
  token: '{{ .account }}.{{ .key }}'
  hosts: ['{{ .region }}.example.com']
  prefix: '{{ .id }}: '
  methods: '{{ .methods }}'
  paths: '{{ .projects }}'
`
		// fixed returns the rules.
		fixed := func(args ...string) string {
			GinkgoHelper()
			_, after, found := strings.Cut(succeed(append([]string{"show"}, args...)...), "\n  1. ")
			Expect(found).To(BeTrue())
			return after
		}
		BeforeEach(func() { write(map[string]string{"report.yaml": report}) })

		It("is shown with its expression, also a secret one", func() {
			Expect(fixed("./report.yaml")).To(Equal("<methods> https://<region>.example.com<projects>\n       Authorization: <id>: <account>.<key>\n"))
		})

		It("hides a secret one as soon as --set gives a part of it", func() {
			for _, name := range []string{"account", "key"} {
				out := succeed("show", "./report.yaml", "--set", name+"=s3cret")
				Expect(out).To(And(HaveSuffix("\n       Authorization: <id>: <token>\n"), Not(ContainSubstring("s3cret"))))
			}
			Expect(fixed("./report.yaml", "--set", "account={{ .key }}")).To(HaveSuffix(" <token>\n"))
			Expect(fixed("./report.yaml", "--set", "account=")).To(HaveSuffix(" <token>\n"))
			Expect(fixed("./report.yaml", "--set", "region=us")).To(HaveSuffix(" <account>.<key>\n"))
		})

		It("is shown for a partial binding, without the values of a secret one", func() {
			const head = bindingHead + "id: api\npolicy: ./report.yaml\nresolve: partial\n"
			write(map[string]string{"report.yaml": report, "none.yaml": head, "part.yaml": head + "parameters: { account: env://S3CRET, region: env://R }\n"})
			Expect(succeed("show", "--bindings", "none.yaml")).To(Equal(`api: report
  ` + legend + `    account   [rs]  string
    key       [rs]  string
    projects  [r-]  list
    methods   [--]  list    (default=GET)
    region    [--]  string  (default=eu)
  1. <methods> https://<region>.example.com<projects>
       Authorization: api: <account>.<key>
`))
			Expect(fixed("--bindings", "part.yaml")).To(And(
				ContainSubstring(" https://<env://R>.example.com<projects>\n"), HaveSuffix(" api: <token>\n"), Not(ContainSubstring("S3CRET"))))
		})

		It("is shown for a partial binding with its ID in a default, and without the default of a secret", func() {
			write(map[string]string{
				"p.yaml": policyHead + `id: p
extends: core.http.bearer
vars: { user: { default: 'agent-{{ .id }}' } }
parameters: { token: '{{ var "header" }}{{ .key }}', header: '{{ var "header" }}', hosts: [a.example.com], prefix: '{{ .user }} ' }
`,
				"b.yaml": bindingHead + "id: api\npolicy: ./p.yaml\nresolve: partial\nparameters: { key: env://KEY }\n",
			})
			out := succeed("show", "--bindings", "b.yaml")
			Expect(out).To(And(
				ContainSubstring("    header  [-s]  string  (default=<secret>)\n    user    [--]  string  (default=agent-api)\n"),
				HaveSuffix("       <header>: <user> <token>\n"), Not(ContainSubstring("Authorization"))))
		})

		It("is hidden if a default is part of a secret one", func() {
			write(map[string]string{"p.yaml": policyHead + `id: p
extends: core.http.bearer
parameters:
  token: '{{ (var "header").default }}{{ .key }}'
  hosts: ['{{ .tenant }}.example.com']
vars: { tenant: { secret: true } }
`})
			Expect(fixed("./p.yaml")).To(And(
				ContainSubstring(" https://<tenant>.example.com/*\n"), HaveSuffix(" Bearer <token>\n")))
			Expect(fixed("./p.yaml", "--set", "tenant=s3cret")).To(ContainSubstring(" https://<hosts>/*\n"))
		})

		It("is shown with the rules that a secret is part of, until it has a value", func() {
			write(map[string]string{"p.yaml": policyHead + `id: p
extends: core.http.token
vars: { tenant: { secret: true } }
parameters: { token: '{{ .t }}', rules: [{ host: '{{ .tenant }}.example.com', in: [{ path: true }] }] }
`})
			Expect(fixed("./p.yaml")).To(Equal("ANY https://<tenant>.example.com/*\n       <t> in the path\n"))
			Expect(fixed("./p.yaml", "--set", "tenant=s3cret")).To(Equal("<rules>\n"))
		})
	})

	It("does not print the default of a secret variable", func() {
		write(map[string]string{"p.yaml": policyHead + "id: p\n" +
			"extends: core.http.bearer\nparameters: { token: '{{ var \"header\" }}{{ .key }}', header: '{{ var \"header\" }}', hosts: [a.example.com] }\n"})
		Expect(succeed("show", "./p.yaml")).To(And(
			ContainSubstring("  header  [-s]  string  (default=<secret>)\n"), Not(ContainSubstring("Authorization"))))
	})

	DescribeTable("refuses a policy with a literal secret and does not print it", func(vars, token string) {
		write(map[string]string{"p.yaml": policyHead + "id: p\n" +
			"extends: core.http.bearer\nvars: " + vars + "\nparameters: { hosts: [a.example.com], token: '" + token + "' }\n"})
		code, stdout, stderr := run("show", "./p.yaml")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(ContainSubstring("p.yaml:5: vars.suffix.default: is the default of a secret"))
	},
		Entry("as the whole value", "{ suffix: { default: s3cret } }", "{{ .suffix }}"),
		Entry("in a text", "{ suffix: { default: s3cret } }", "sk-{{ .suffix }}"),
	)

	It("shows an unknown name only if it looks like one", func() {
		write(map[string]string{
			"plain.yaml": bindingHead + "id: a\npolicy: core.http.token\nparameters: { tokn: env://T, rules: [{ host: a.example.com }] }\n",
			"odd.yaml":   bindingHead + "id: a\npolicy: core.http.token\nparameters: { 's3cret x': env://T, rules: [{ host: a.example.com }] }\n",
			"twice.yaml": bindingHead + "id: a\npolicy: core.render.secrets\nparameters:\n  's3cret x': 1\n  's3cret x': 1\n",
		})
		for file, want := range map[string]string{
			"plain": "plain.yaml:5: parameters.tokn: unknown variable",
			"odd":   "odd.yaml:5: parameters: has a field with a wrong name",
			"twice": "twice.yaml:7: parameters.(hidden): is given twice",
		} {
			code, _, stderr := run("show", "--bindings", file+".yaml")
			Expect(code).To(Equal(1))
			Expect(stderr).To(ContainSubstring(want))
		}
	})

	It("prints no control characters from a policy or a binding", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: b\npolicy: core.render.secrets\nparameters: { \"a\\e[2J\\nb\": 1 }\n"})
		Expect(succeed("show", "--bindings", "b.yaml")).To(Equal("b: core.render.secrets\n  a\\x1b[2J\\nb  [-s]\n"))
		// Checks refuse them once the whole value is known.
		write(map[string]string{"p.yaml": policyHead + "id: p\n" +
			"extends: core.http.basic\nparameters: { username: \"a\\e[2Jb{{ .user }}\", password: '{{ .p }}', hosts: [a.example.com] }\n"})
		Expect(succeed("show", "./p.yaml")).To(And(ContainSubstring(`a\x1b[2Jb`), Not(ContainSubstring("\x1b"))))
	})

	It("reports a wrong --set without its value", func() {
		write(threeLevels)
		code, stdout, stderr := run("show", "./leaf.yaml", "--set", "team=s3cret")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(ContainSubstring("--set: team: "))
	})
})
