package cli_test

import (
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("show", func() {
	It("prints what a policy needs, as in the spec", func() {
		write(map[string]string{"policies/telegram.yaml": telegramPolicy})
		Expect(succeed("show", "./policies/telegram.yaml")).To(Equal(`./policies/telegram.yaml  ->  core.http.token

Fill in:
  token   string, secret, required

Fixed:
  rules   api.telegram.org, any method, any path, secret in the URL path
`))
	})

	It("tries a policy with --set and hides the secret", func() {
		write(map[string]string{"policies/crm.yaml": policyHead + "id: p\n" +
			"extends: core.http.bearer\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: ['{{ .tenant }}.example.com']\n"})
		Expect(succeed("show", "./policies/crm.yaml", "--set", "token=s3cret", "--set", "tenant=eu")).To(Equal(`./policies/crm.yaml  ->  core.http.bearer

Fixed:
  header   Authorization
  hosts    eu.example.com
  methods  *
  paths    /*
  prefix   "Bearer "
  require  true
  token    <secret>
`))
	})

	It("prints every case of a policy of three levels", func() {
		write(threeLevels)
		Expect(succeed("show", "./leaf.yaml")).To(Equal(`./leaf.yaml  ->  ./middle.yaml  ->  core.http.bearer

Fill in:
  apiKey   string, secret, required
  team     number, required
  methods  list, default [GET]

Fixed:
  header   X-Key
  hosts    team-{{ .team }}.example.com
  paths    /*
  prefix   "Bearer "
  require  true
  token    {{ .apiKey }}
`))
	})

	It("prints a core policy", func() {
		Expect(succeed("show", "core.http.basic")).To(Equal(`core.http.basic

Fill in:
  hosts     list, required
  password  string, secret, required
  username  string, required
  methods   list, default [*]
  paths     list, default [/*]
  require   boolean, default true
`))
	})

	It("says that core.render.secrets takes any names", func() {
		Expect(succeed("show", "core.render.secrets")).To(Equal("core.render.secrets\n\nFill in:\n  any names, all secret\n"))
	})

	It("prints what bindings resolve to", func() {
		write(map[string]string{
			"policies/telegram.yaml": telegramPolicy,
			"agent1/a.yaml":          telegramBinding,
			"agent1/b.yaml": bindingsHead +
				"  - { id: api, policy: core.http.bearer, resolve: partial, parameters: { hosts: [a.example.com, b.example.com], header: env://H } }\n" +
				"  - { id: extra, policy: core.render.secrets, parameters: { key: s3cret } }\n",
		})
		Expect(succeed("show", "--bindings", "agent1")).To(Equal(`telegram: ../policies/telegram.yaml  ->  core.http.token

Fixed:
  rules   api.telegram.org, any method, any path, secret in the URL path
  token   <secret>

api: core.http.bearer

Fill in:
  token    string, secret, required
  methods  list, default [*]
  paths    list, default [/*]
  prefix   string, default "Bearer "
  require  boolean, default true

Fixed:
  header  <env://H>
  hosts   a.example.com, b.example.com

extra: core.render.secrets

Fixed:
  key     <secret>
`))
	})

	It("describes every form of a rule", func() {
		write(map[string]string{"p.yaml": policyHead + `id: p
extends: core.http.token
parameters:
  token: '{{ var "token" }}'
  rules:
    - host: a.example.com
    - host: b.example.com
      methods: [GET, POST]
      paths: [/x/*]
      require: false
      in: [{ header: X-Key }, { header: Authorization, prefix: "token " }, { query: key }]
    - host: c.example.com
      in: [{ basic: { username: me } }]
`})
		Expect(succeed("show", "./p.yaml")).To(HaveSuffix(`
  rules   a.example.com, any method, any path, secret in the header Authorization after "Bearer "
          b.example.com, methods [GET, POST], paths [/x/*], secret in the header X-Key or the header Authorization after "token " or the query parameter key, stand-in not required
          c.example.com, any method, any path, secret in the password of basic authentication for user me
`))
	})

	It("says that a rule restricts neither method nor path, also if the policy spells it out", func() {
		write(map[string]string{"p.yaml": policyHead + `id: p
extends: core.http.token
parameters:
  token: '{{ var "token" }}'
  rules: [{ host: a.example.com, methods: ["*"], paths: ["/*"], require: true, in: [{ header: X-Key, prefix: "" }] }]
`})
		Expect(succeed("show", "./p.yaml")).To(HaveSuffix("\n  rules   a.example.com, any method, any path, secret in the header X-Key\n"))
	})

	It("says which of the two a rule does not restrict", func() {
		write(map[string]string{"p.yaml": policyHead + `id: p
extends: core.http.token
parameters:
  token: '{{ var "token" }}'
  rules:
    - { host: a.example.com, methods: [GET], in: [{ path: true }] }
    - { host: b.example.com, paths: [/x], in: [{ path: true }] }
    - { host: c.example.com, methods: '{{ .m }}', paths: ['/{{ .p }}'], in: [{ path: true }] }
vars: { m: { type: list, default: ["*"] } }
`})
		Expect(succeed("show", "./p.yaml")).To(HaveSuffix(`
  rules   a.example.com, methods [GET], any path, secret in the URL path
          b.example.com, any method, paths [/x], secret in the URL path
          c.example.com, methods {{ .m }}, paths [/{{ .p }}], secret in the URL path
`))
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
		// fixed returns the last section of show.
		fixed := func(args ...string) string {
			GinkgoHelper()
			_, after, found := strings.Cut(succeed(append([]string{"show"}, args...)...), "\nFixed:\n")
			Expect(found).To(BeTrue())
			return after
		}
		BeforeEach(func() { write(map[string]string{"report.yaml": report}) })

		It("is shown with its expression, also a secret one", func() {
			Expect(fixed("./report.yaml")).To(Equal(`  header   Authorization
  hosts    {{ .region }}.example.com
  paths    {{ .projects }}
  prefix   "{{ .id }}: "
  require  true
  token    {{ .account }}.{{ .key }}
`))
		})

		It("hides a secret one as soon as --set gives a part of it", func() {
			for _, name := range []string{"account", "key"} {
				out := succeed("show", "./report.yaml", "--set", name+"=s3cret")
				Expect(out).To(And(HaveSuffix("\n  token    <secret>\n"), Not(ContainSubstring("s3cret"))))
			}
			Expect(fixed("./report.yaml", "--set", "account={{ .key }}")).To(HaveSuffix("  token    <secret>\n"))
			Expect(fixed("./report.yaml", "--set", "account=")).To(HaveSuffix("  token    <secret>\n"))
			Expect(fixed("./report.yaml", "--set", "region=us")).To(HaveSuffix("  token    {{ .account }}.{{ .key }}\n"))
		})

		It("is shown for a partial binding, without the values of a secret one", func() {
			const head = bindingHead + "id: api\npolicy: ./report.yaml\nresolve: partial\n"
			write(map[string]string{"report.yaml": report, "none.yaml": head, "part.yaml": head + "parameters: { account: env://S3CRET, region: env://R }\n"})
			Expect(succeed("show", "--bindings", "none.yaml")).To(Equal(`api: ./report.yaml  ->  core.http.bearer

Fill in:
  account   string, secret, required
  key       string, secret, required
  projects  list, required
  methods   list, default [GET]
  region    string, default eu

Fixed:
  header   Authorization
  hosts    {{ .region }}.example.com
  paths    {{ .projects }}
  prefix   "api: "
  require  true
  token    {{ .account }}.{{ .key }}
`))
			Expect(fixed("--bindings", "part.yaml")).To(And(
				ContainSubstring("  hosts    <env://R>.example.com\n"), HaveSuffix("  token    <secret>\n"), Not(ContainSubstring("S3CRET"))))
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
				ContainSubstring("  header  string, secret, default <secret>\n  user    string, default agent-api\n"),
				ContainSubstring("  prefix   \"{{ .user }} \"\n"), Not(ContainSubstring("Authorization"))))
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
				ContainSubstring("  hosts    {{ .tenant }}.example.com\n"), HaveSuffix("  token    <secret>\n")))
			Expect(fixed("./p.yaml", "--set", "tenant=s3cret")).To(ContainSubstring("  hosts    <secret>\n"))
		})

		It("is shown with the rules that a secret is part of, until it has a value", func() {
			write(map[string]string{"p.yaml": policyHead + `id: p
extends: core.http.token
vars: { tenant: { secret: true } }
parameters: { token: '{{ .t }}', rules: [{ host: '{{ .tenant }}.example.com', in: [{ path: true }] }] }
`})
			Expect(fixed("./p.yaml")).To(Equal("  rules   {{ .tenant }}.example.com, any method, any path, secret in the URL path\n  token   {{ .t }}\n"))
			Expect(fixed("./p.yaml", "--set", "tenant=s3cret")).To(Equal("  rules   <secret>\n  token   {{ .t }}\n"))
		})
	})

	It("does not print the default of a secret variable", func() {
		write(map[string]string{"p.yaml": policyHead + "id: p\n" +
			"extends: core.http.bearer\nparameters: { token: '{{ var \"header\" }}{{ .key }}', header: '{{ var \"header\" }}', hosts: [a.example.com] }\n"})
		Expect(succeed("show", "./p.yaml")).To(And(
			ContainSubstring("header  string, secret, default <secret>\n"), Not(ContainSubstring("Authorization"))))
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

	It("prints no control characters from a policy", func() {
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
