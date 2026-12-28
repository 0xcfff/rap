package cli_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// threeLevels has every case of the spec: fixed, sealed with a default, passed
// on, new variable, changed default.
var threeLevels = map[string]string{
	"middle.yaml": policyHead + `id: middle
extends: core.http.bearer
vars:
  tenant: {}
  methods: { default: [GET] }
parameters:
  token: '{{ var "token" }}'
  hosts: ['{{ .tenant }}.example.com']
  header: X-Key
  methods: '{{ .methods }}'
`,
	"leaf.yaml": policyHead + `id: leaf
extends: ./middle.yaml
vars:
  team: { type: number }
parameters:
  token: '{{ .apiKey }}'
  tenant: team-{{ .team }}
  methods: '{{ var "methods" }}'
`,
}

func with(base map[string]string, name, text string) map[string]string {
	files := map[string]string{name: text}
	for n, t := range base {
		files[n] = t
	}
	return files
}

var _ = Describe("validate", func() {
	It("checks everything of one agent, from several folders", func() {
		write(map[string]string{
			"policies/telegram.yaml": telegramPolicy,
			"base/telegram.yaml":     telegramBinding,
			"agent1/extra.yaml":      bindingHead + "id: extra\npolicy: core.render.secrets\nparameters: { key: env://NOT_SET_ANYWHERE }\n",
		})
		Expect(succeed("validate", "--bindings", "base/", "--bindings", "agent1/")).To(Equal("valid: 2 bindings\n"))
	})

	It("checks policies given as arguments, mixed with flags", func() {
		write(map[string]string{
			"policies/telegram.yaml": telegramPolicy,
			"base/telegram.yaml":     telegramBinding,
		})
		Expect(succeed("validate", "./policies/telegram.yaml", "--bindings", "base", "core.http.basic")).
			To(Equal("valid: 1 binding, 2 policies\n"))
		Expect(succeed("validate", "--", "./policies/telegram.yaml")).To(Equal("valid: 1 policy\n"))
	})

	It("warns of a variable that is declared and used nowhere", func() {
		write(map[string]string{
			"base.yaml": policyHead + "id: base\nextends: core.http.bearer\nvars:\n  note: { default: none }\n  host: {}\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: ['{{ .host }}']\n",
			"leaf.yaml": policyHead + "id: leaf\nextends: ./base.yaml\nparameters:\n  token: '{{ var \"token\" }}'\n  host: a.example.com\n",
		})
		code, stdout, stderr := run("validate", "./base.yaml")
		Expect(code).To(Equal(0))
		Expect(stdout).To(Equal("valid: 1 policy\n"))
		Expect(stderr).To(Equal("rap validate: warning: base.yaml:6: vars.note: is declared but used nowhere: a value for it has no effect\n"))

		code, _, inParent := run("validate", "./leaf.yaml")
		Expect(code).To(Equal(0))
		Expect(inParent).To(Equal(stderr))
	})

	It("warns of different policies with one ID, given or used by a binding", func() {
		policy := policyHead + "id: crm\nextends: core.http.bearer\nparameters: { token: '{{ var \"token\" }}', hosts: [a.example.com] }\n"
		write(map[string]string{
			"a.yaml": policy, "b.yaml": policy, "c.yaml": policyHead + "id: c\nextends: ./b.yaml\nparameters: { token: '{{ var \"token\" }}' }\n",
			"bind.yaml": bindingHead + "id: x\npolicy: ./b.yaml\nresolve: partial\n",
		})
		const warning = "rap validate: warning: b.yaml:3: id: is also the ID of a.yaml\n"
		for _, args := range [][]string{{"./a.yaml", "./b.yaml"}, {"./a.yaml", "./c.yaml"}, {"./a.yaml", "--bindings", "bind.yaml"}} {
			code, _, stderr := run(append([]string{"validate"}, args...)...)
			Expect(code).To(Equal(0))
			Expect(stderr).To(Equal(warning))
		}
		succeed("validate", "./a.yaml", "./a.yaml")
	})

	It("takes what follows -- as arguments", func() {
		code, _, stderr := run("validate", "--", "--bindings")
		Expect(code).To(Equal(1))
		Expect(stderr).To(ContainSubstring("<reference>: not a known reference"))
	})

	It("accepts a partial binding", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: api\npolicy: core.http.bearer\nresolve: partial\n"})
		Expect(succeed("validate", "--bindings", "b.yaml")).To(Equal("valid: 1 binding\n"))
	})

	It("reports the problems of all inputs at once", func() {
		write(map[string]string{
			"p.yaml": policyHead + "id: p\nextends: core.http.nothing\n",
			"b.yaml": bindingHead + "id: api\npolicy: core.http.bearer\nparameters: { hosts: [a.example.com] }\n",
		})
		code, stdout, stderr := run("validate", "./p.yaml", "--bindings", "b.yaml")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(And(ContainSubstring("p.yaml:4: extends: "), ContainSubstring("b.yaml:5: parameters.token: ")))
	})

	Context("with nothing in it to bind", func() {
		BeforeEach(func() {
			write(map[string]string{
				"agent1/notes.txt": "", "none.yaml": "apiVersion: rap/v1\nkind: PolicyBindings\nbindings: []\n",
				"base/b.yaml": bindingHead + "id: extra\npolicy: core.render.secrets\nparameters: { key: env://K }\n",
				"policy.yaml": policyHead + "id: policy\nextends: core.http.bearer\n", "t.tmpl": "{{ len .bindings }}",
			})
		})

		DescribeTable("warns and goes on with what there is", func(want, warning string, args ...string) {
			code, stdout, stderr := run(args...)
			Expect(stderr).To(Equal("rap " + args[0] + ": warning: " + warning + "\n"))
			Expect(code).To(Equal(0))
			Expect(stdout).To(Equal(want))
		},
			Entry("a folder", "valid: 0 bindings\n", "agent1/: holds no bindings; folders in it are not read", "validate", "--bindings", "agent1/"),
			Entry("a folder next to one with bindings", "valid: 1 binding\n", "agent1/: holds no bindings; folders in it are not read",
				"validate", "--bindings", "base/", "--bindings", "agent1/"),
			Entry("an empty list", "valid: 0 bindings\n", "none.yaml:3: bindings: is empty", "validate", "--bindings", "none.yaml"),
			Entry("show", "", "none.yaml:3: bindings: is empty", "show", "--bindings", "none.yaml"),
			Entry("render", "0", "none.yaml:3: bindings: is empty", "render", "--bindings", "none.yaml", "--template", "t.tmpl"),
			Entry("fetch", "nothing to fetch: everything is local\n", "none.yaml:3: bindings: is empty", "fetch", "--bindings", "none.yaml"),
		)

		DescribeTable("still fails for", func(path, reason string) {
			code, stdout, stderr := run("validate", "--bindings", "base", "--bindings", path)
			Expect(code).To(Equal(1))
			Expect(stdout).To(BeEmpty())
			Expect(stderr).To(Equal("rap validate: " + path + ": " + reason + "\n"))
		},
			Entry("a missing folder", "agent2/", "no such file or directory"),
			Entry("a missing file", "agent2.yaml", "no such file or directory"),
			Entry("a file of another kind", "policy.yaml", "holds no PolicyBinding or PolicyBindings"),
		)

		It("cannot seal nothing: a profile has at least one binding", func() {
			code, stdout, stderr := run("seal", "--bindings", "none.yaml", "-r", "age1x")
			Expect(code).To(Equal(1))
			Expect(stdout).To(BeEmpty())
			Expect(stderr).To(HaveSuffix("rap seal: there are no bindings to seal\n"))
		})
	})

	It("accepts a binding of three levels", func() {
		write(with(threeLevels, "b.yaml", bindingHead+"id: crm\npolicy: ./leaf.yaml\nparameters: { apiKey: env://K, team: 7 }\n"))
		succeed("validate", "--bindings", "b.yaml")
	})

	DescribeTable("names file, field and reason of an error in a binding", func(text, place, reason string) {
		files := with(threeLevels, "b.yaml", text)
		files["telegram.yaml"] = telegramPolicy
		write(files)
		code, stdout, stderr := run("validate", "--bindings", "b.yaml")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(And(ContainSubstring("b.yaml:"), ContainSubstring(place+": "), ContainSubstring(reason)))
	},
		Entry("unknown field", bindingHead+"id: a\npolicy: ./telegram.yaml\nsecret: s3cret\n", "secret", "unknown field"),
		Entry("no id", bindingHead+"policy: ./telegram.yaml\n", "id", "required"),
		Entry("wrong id", bindingHead+"id: Tele_gram\npolicy: ./telegram.yaml\n", "id", "lowercase letters"),
		Entry("id used twice", bindingsHead+"  - { id: a, policy: core.render.secrets }\n  - { id: a, policy: core.render.secrets }\n",
			"bindings[1].id", "already used"),
		Entry("no policy", bindingHead+"id: a\n", "policy", "required"),
		Entry("missing file", bindingHead+"id: a\npolicy: ./nothing.yaml\n", "policy", "does not exist"),
		Entry("unknown core policy", bindingHead+"id: a\npolicy: core.http.magic\n", "policy", "unknown core policy"),
		Entry("core policy with a version", bindingHead+"id: a\npolicy: core.http.bearer@v1.0.0\n", "policy", "no version"),
		Entry("short name without a version", bindingHead+"id: a\npolicy: std.telegram.bot\n", "policy", "needs a version"),
		Entry("wrong resolve", bindingHead+"id: a\npolicy: ./telegram.yaml\nresolve: none\n", "resolve", "full or partial"),
		Entry("missing value", bindingHead+"id: a\npolicy: ./telegram.yaml\n", "parameters.token", "required"),
		Entry("literal for a secret", bindingHead+"id: a\npolicy: ./telegram.yaml\nparameters: { token: s3cret }\n", "parameters.token", "use a pointer"),
		Entry("unknown variable", bindingHead+"id: a\npolicy: ./telegram.yaml\nparameters: { token: env://T, x: s3cret }\n", "parameters.x", "unknown variable"),
		Entry("fixed variable", bindingHead+"id: a\npolicy: ./telegram.yaml\nparameters: { token: env://T, rules: [s3cret] }\n", "parameters.rules", "is fixed by telegram.yaml"),
		Entry("variable sealed with its default", bindingHead+"id: a\npolicy: ./leaf.yaml\nparameters: { apiKey: env://K, team: 1, prefix: s3cret }\n",
			"parameters.prefix", "is sealed by middle.yaml"),
		Entry("wrong type", bindingHead+"id: a\npolicy: ./leaf.yaml\nparameters: { apiKey: env://K, team: s3cret }\n", "parameters.team", "must be a number"),
		Entry("* with other methods", bindingHead+"id: a\npolicy: ./leaf.yaml\nparameters: { apiKey: env://K, team: 1, methods: ['*', GET] }\n",
			"parameters.methods", "cannot be mixed"),
		Entry("name in two core.render.secrets bindings",
			bindingsHead+"  - { id: a, policy: core.render.secrets, parameters: { key: s3cret } }\n  - { id: b, policy: core.render.secrets, parameters: { key: env://K } }\n",
			"bindings[1].parameters.key", `binding "a" in b.yaml has the same name`),
	)

	DescribeTable("names file, field and reason of an error in a policy", func(text, place, reason string) {
		write(with(threeLevels, "p.yaml", policyHead+"id: p\n"+text))
		code, stdout, stderr := run("validate", "./p.yaml")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(And(ContainSubstring("p.yaml:"), ContainSubstring(place+": "), ContainSubstring(reason)))
	},
		Entry("unknown field", "extends: core.http.token\nname: crm\n", "name", "unknown field"),
		Entry("no parent", "parameters: {}\n", "extends", "required"),
		Entry("cycle", "extends: ./p.yaml\n", "extends", "cycle: p.yaml -> p.yaml"),
		Entry("two documents", "extends: core.http.token\n---\n"+policyHead+"extends: core.http.token\n", "p.yaml:6", "more than one document"),
		Entry("parent variable not filled", "extends: core.http.bearer\nparameters: { hosts: [a.example.com] }\n", "parameters.token", "required by the parent policy"),
		Entry("value for a sealed variable", "extends: ./leaf.yaml\nparameters: { prefix: s3cret }\n", "parameters.prefix", "is sealed by middle.yaml"),
		Entry("value for an unknown variable", "extends: ./leaf.yaml\nparameters: { nothing: s3cret }\n", "parameters.nothing", "unknown variable"),
		Entry("secret value", "extends: core.http.bearer\nparameters: { token: s3cret, hosts: [a.example.com] }\n", "parameters.token", "is secret"),
		Entry("list inside a text", "extends: core.http.bearer\nvars: { l: { type: list } }\nparameters: { token: '{{ .t }}', hosts: ['x{{ .l }}'] }\n",
			"parameters.hosts[0]", "cannot be part of a text"),
		Entry("function in an expression", "extends: core.http.bearer\nparameters: { token: '{{ env \"T\" }}', hosts: [a.example.com] }\n",
			"parameters.token", "not a valid expression"),
		Entry("core.render.secrets as the parent", "extends: core.render.secrets\n", "extends", "cannot be extended"),
	)

	DescribeTable("names file, field and reason of an error in the settings file", func(text, place, reason string) {
		write(map[string]string{"conf/settings.yaml": configHead + text})
		code, _, stderr := run("validate", "core.http.bearer", "--config", "conf/settings.yaml")
		Expect(code).To(Equal(1))
		Expect(stderr).To(And(ContainSubstring("conf/settings.yaml:"), ContainSubstring(place+": "), ContainSubstring(reason)))
	},
		Entry("std", "sources: { std: github.com/acme/infra//x }\n", "sources.std", "cannot be changed; only a default version can be given"),
		Entry("a branch as version of std", "sources: { std: { version: main } }\n", "sources.std.version", "must be a version such as v1.0.0, not a commit ID"),
		Entry("a commit as version of std", "sources: { std: { version: abcdef6789012345678901234567890123456789 } }\n", "sources.std.version", "a fork"),
		Entry("core", "sources: { core: github.com/acme/infra//x }\n", "sources.core", "cannot be redefined"),
		Entry("unknown field", "secrets: s3cret\n", "secrets", "unknown field"),
	)

	It("fails if the given settings file does not exist", func() {
		code, _, stderr := run("validate", "core.http.bearer", "--config", "nothing.yaml")
		Expect(code).To(Equal(1))
		Expect(stderr).To(ContainSubstring("nothing.yaml"))
	})
})
