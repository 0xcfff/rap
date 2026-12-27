package cli_test

import (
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
  placeholder  0000000000:rap-{{ .id }}-placeholder
  rules        api.telegram.org, secret in the URL path
`))
	})

	It("tries a policy with --set and hides the secret", func() {
		write(map[string]string{"policies/crm.yaml": policyHead +
			"extends: core.http.bearer\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: ['{{ .tenant }}.example.com']\n"})
		Expect(succeed("show", "./policies/crm.yaml", "--set", "token=s3cret", "--set", "tenant=eu")).To(Equal(`./policies/crm.yaml  ->  core.http.bearer

Fixed:
  header       Authorization
  hosts        eu.example.com
  methods      *
  paths        /*
  placeholder  rap-{{ .id }}-placeholder
  prefix       "Bearer "
  require      true
  token        <secret>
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
  header       X-Key
  hosts        team-{{ .team }}.example.com
  paths        /*
  placeholder  rap-{{ .id }}-placeholder
  prefix       "Bearer "
  require      true
`))
	})

	It("prints a core policy", func() {
		Expect(succeed("show", "core.http.basic")).To(Equal(`core.http.basic

Fill in:
  hosts        list, required
  password     string, secret, required
  username     string, required
  methods      list, default [*]
  paths        list, default [/*]
  placeholder  string, default rap-{{ .id }}-placeholder
  require      boolean, default true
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
  placeholder  0000000000:rap-telegram-placeholder
  rules        api.telegram.org, secret in the URL path
  token        <secret>

api: core.http.bearer

Fill in:
  token   string, secret, required

Fixed:
  header       <env://H>
  hosts        a.example.com, b.example.com
  methods      *
  paths        /*
  placeholder  rap-api-placeholder
  prefix       "Bearer "
  require      true

extra: core.render.secrets

Fixed:
  key     <secret>
`))
	})

	It("describes every form of a rule", func() {
		write(map[string]string{"p.yaml": policyHead + `extends: core.http.token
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
  rules        a.example.com, secret in the header Authorization after "Bearer "
               b.example.com, methods [GET, POST], paths [/x/*], secret in the header X-Key or the header Authorization after "token " or the query parameter key, placeholder not required
               c.example.com, secret in the password of basic authentication for user me
`))
	})

	It("leaves out what a rule does not restrict", func() {
		write(map[string]string{"p.yaml": policyHead + `extends: core.http.token
parameters:
  token: '{{ var "token" }}'
  rules: [{ host: a.example.com, methods: ["*"], paths: ["/*"], require: true, in: [{ header: X-Key, prefix: "" }] }]
`})
		Expect(succeed("show", "./p.yaml")).To(HaveSuffix("\n  rules        a.example.com, secret in the header X-Key\n"))
	})

	It("does not print the default of a secret variable", func() {
		write(map[string]string{"p.yaml": policyHead +
			"extends: core.http.bearer\nparameters: { token: '{{ var \"header\" }}{{ .key }}', header: '{{ var \"header\" }}', hosts: [a.example.com] }\n"})
		Expect(succeed("show", "./p.yaml")).To(And(
			ContainSubstring("header  string, secret, default <secret>\n"), Not(ContainSubstring("Authorization"))))
	})

	DescribeTable("refuses a policy with a literal secret and does not print it", func(vars, token string) {
		write(map[string]string{"p.yaml": policyHead +
			"extends: core.http.bearer\nvars: " + vars + "\nparameters: { hosts: [a.example.com], token: '" + token + "' }\n"})
		code, stdout, stderr := run("show", "./p.yaml")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(ContainSubstring("p.yaml:4: vars.suffix.default: is the default of a secret"))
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
		write(map[string]string{"p.yaml": policyHead +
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
