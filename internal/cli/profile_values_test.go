package cli_test

import (
	"fmt"
	"os"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// Specs for bindings that are special in a profile: with other parameters than
// the rest, and with an empty secret. The expected result is always that of render --bindings.
var _ = Describe("a profile gives the same result as its bindings", func() {
	var recipient string
	BeforeEach(func() {
		home := GinkgoT().TempDir()
		GinkgoT().Setenv("HOME", home)
		GinkgoT().Setenv("XDG_CONFIG_HOME", home)
		GinkgoT().Setenv("SOPS_AGE_KEY_FILE", "key.txt")
	})
	// prepare writes the files into a new folder, and a key of the recipient.
	prepare := func(files map[string]string) {
		GinkgoHelper()
		write(files)
		recipient = makeKey("key.txt")
	}
	// through unseals the profiles and renders the result.
	through := func(template string, profiles ...string) string {
		GinkgoHelper()
		args := []string{"unseal"}
		for _, p := range profiles {
			args = append(args, "--profile", p)
		}
		return pipe(succeed(args...), "render", "--profile", "-", "--template", template)
	}
	// warned runs a command that succeeds with warnings only, and returns them.
	warned := func(args ...string) string {
		GinkgoHelper()
		code, stdout, stderr := run(args...)
		Expect(code).To(Equal(0), stderr)
		Expect(stdout).To(BeEmpty())
		return stderr
	}

	const policy = policyHead + `id: policy
extends: core.db.postgres
parameters:
  host: db.example.com
  database: '{{ var "database" }}'
  username: '{{ var "username" }}'
  password: '{{ var "password" }}'
`
	DescribeTable("for a PostgreSQL connection string", func(password string) {
		GinkgoT().Setenv("DB_PASSWORD", password)
		database, username := fmt.Sprintf("%q", "db"+oddDatabase), fmt.Sprintf("%q", "user"+oddText)
		const head = bindingHead + "id: db\npolicy: ./policy.yaml\n"
		prepare(map[string]string{
			"policy.yaml": policy,
			"whole.yaml":  head + "parameters: { database: " + database + ", username: " + username + ", password: env://DB_PASSWORD }\n",
			"a.yaml":      head + "resolve: partial\nparameters: { database: " + database + " }\n",
			"b.yaml":      head + "parameters: { username: " + username + ", password: env://DB_PASSWORD }\n",
			"core-a.yaml": bindingHead + "id: db\npolicy: core.db.postgres\nresolve: partial\nparameters: { host: db.example.com, port: 5432, sslmode: verify-full, password: env://DB_PASSWORD }\n",
			"core-b.yaml": bindingHead + "id: db\npolicy: core.db.postgres\nparameters: { database: " + database + ", username: " + username + " }\n",
		})
		want := succeed("render", "--bindings", "whole.yaml", "--template", databaseTemplate)
		Expect(want).To(HavePrefix("DB=postgres://user"))

		succeed("seal", "--bindings", "whole.yaml", "-r", recipient, "--output", "whole.profile")
		Expect(through(databaseTemplate, "whole.profile")).To(Equal(want))

		for _, prefix := range []string{"", "core-"} {
			succeed("seal", "--bindings", prefix+"a.yaml", "-r", recipient, "--output", prefix+"a.profile")
			succeed("seal", "--profile", prefix+"a.profile", "-r", recipient, "--bindings", prefix+"b.yaml", "--output", prefix+"b.profile")
			Expect(through(databaseTemplate, prefix+"b.profile", prefix+"a.profile")).To(Equal(want), prefix)
			Expect(read(prefix+"a.profile") + read(prefix+"b.profile")).NotTo(ContainSubstring(password))
		}
	},
		Entry("with a plain password", "made-up-password"),
		Entry("with every special character", "pw"+oddText),
		Entry("with text that looks encoded", "%2B+%20%%25"),
		Entry("with text that looks like YAML, a pointer and an expression", `"env://X": {{ .id }} # 'x'`),
		Entry("with spaces at the ends", "  made up  "),
	)

	Context("for an empty secret", func() {
		const template = "{{ range .bindings }}{{ .id }}={{ .secrets.token | quote }}{{ .parameters.prefix | quote }}\n{{ end }}key={{ .values.key | quote }}"
		BeforeEach(func() {
			GinkgoT().Setenv("EMPTY", "")
			prepare(map[string]string{
				"whole.yaml": bindingsHead +
					"  - { id: api, policy: core.http.bearer, parameters: { token: env://EMPTY, hosts: [a.example.com], prefix: env://EMPTY } }\n" +
					"  - { id: extra, policy: core.render.secrets, parameters: { key: env://EMPTY } }\n",
				"a.yaml": bindingsHead +
					"  - { id: api, policy: core.http.bearer, resolve: partial, parameters: { hosts: [a.example.com], prefix: env://EMPTY } }\n" +
					"  - { id: extra, policy: core.render.secrets, parameters: { key: env://EMPTY } }\n",
				"b.yaml": bindingHead + "id: api\npolicy: core.http.bearer\nparameters: { token: env://EMPTY }\n",
				"t.tmpl": template,
			})
		})

		It("in a whole profile, with a warning that everyone can see it", func() {
			want := succeed("render", "--bindings", "whole.yaml", "--template", "t.tmpl")
			Expect(want).To(Equal("api=\"\"\"\"\nkey=\"\""))
			Expect(warned("seal", "--bindings", "whole.yaml", "-r", recipient, "--output", "p.profile")).To(And(
				ContainSubstring("bindings[0].parameters.token: the secret is empty"),
				ContainSubstring("bindings[1].parameters.key: the secret is empty")))
			Expect(read("p.profile")).To(ContainSubstring(`secretValue: ""`))
			Expect(through("t.tmpl", "p.profile")).To(Equal(want))
		})

		It("in a completed profile, where it counts as filled", func() {
			want := succeed("render", "--bindings", "whole.yaml", "--template", "t.tmpl")
			warned("seal", "--bindings", "a.yaml", "-r", recipient, "--output", "a.profile")
			Expect(warned("seal", "--profile", "a.profile", "-r", recipient, "--bindings", "b.yaml", "--output", "b.profile")).
				To(Equal("rap seal: warning: b.yaml:4: policy: the secrets that this binding adds go to a.example.com: values in a.profile say so, and your policy leaves it open\n" +
					"rap seal: warning: b.yaml:5: parameters.token: the secret is empty, which everyone can see in the profile\n"))
			Expect(through("t.tmpl", "a.profile", "b.profile")).To(Equal(want))

			Expect(os.WriteFile("again.yaml", []byte(bindingHead+"id: api\npolicy: core.http.bearer\nparameters: { token: env://EMPTY, prefix: x }\n"), 0o600)).To(Succeed())
			Expect(warned("seal", "--profile", "a.profile", "-r", recipient, "--bindings", "again.yaml", "--output", "again.profile")).
				To(HavePrefix("rap seal: warning: again.yaml:5: parameters.prefix: differs from the value in a.profile, which is final: yours is not used\n"))
		})
	})

	It("for a template that uses what only some bindings have", func() {
		GinkgoT().Setenv("DB_PASSWORD", "made-up-password")
		prepare(map[string]string{
			"b.yaml": bindingsHead +
				"  - { id: db, policy: core.db.postgres, parameters: { host: db.example.com, database: crm, username: app, password: env://DB_PASSWORD } }\n" +
				"  - { id: api, policy: core.http.bearer, parameters: { token: env://DB_PASSWORD, hosts: [a.example.com] } }\n",
			"skip.tmpl":  "{{ range .bindings }}{{ if .parameters.hosts }}{{ .id }}={{ first .parameters.hosts }}\n{{ end }}{{ end }}",
			"print.tmpl": "{{ range .bindings }}{{ .parameters.hosts }}{{ end }}",
		})
		succeed("seal", "--bindings", "b.yaml", "-r", recipient, "--output", "p.profile")
		succeed("unseal", "--profile", "p.profile", "--output", "open.yaml")
		Expect(succeed("render", "--profile", "open.yaml", "--template", "skip.tmpl")).To(Equal("api=a.example.com\n"))
		Expect(fail(1, "render", "--profile", "open.yaml", "--template", "print.tmpl")).
			To(Equal(fail(1, "render", "--bindings", "b.yaml", "--template", "print.tmpl")))
	})
})
