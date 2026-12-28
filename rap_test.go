package rap_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
)

const (
	bindingHead  = "apiVersion: rap/v1\nkind: PolicyBinding\n"
	bindingsHead = "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n"
	configHead   = "apiVersion: rap/v1\nkind: Config\n"
	secretValue  = "s3cret-value"
)

// write puts files into a new folder and makes it the current one for the
// spec. Files that end in .sh can be run.
func write(files map[string]string) {
	GinkgoHelper()
	GinkgoT().Chdir(GinkgoT().TempDir())
	for name, text := range files {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		Expect(os.MkdirAll(filepath.Dir(name), 0o755)).To(Succeed())
		Expect(os.WriteFile(name, []byte(text), mode)).To(Succeed())
	}
}

// engine returns one with only the given environment.
func engine(env map[string]string) *rap.Engine {
	GinkgoHelper()
	e, err := rap.New(rap.Options{LookupEnv: func(name string) (string, bool) {
		v, ok := env[name]
		return v, ok
	}})
	Expect(err).NotTo(HaveOccurred())
	return e
}

func resolve(e *rap.Engine, s rap.Secrets, paths ...string) ([]*rap.ResolvedBinding, error) {
	bindings, err := e.LoadBindings(paths)
	if err != nil {
		return nil, err
	}
	return e.Resolve(context.Background(), bindings, s)
}

func values(b *rap.ResolvedBinding) map[string]any {
	m := map[string]any{}
	for _, p := range b.Parameters {
		m[p.Name] = p.Value
	}
	return m
}

// expectProblem checks that err names file and field, gives the reason and
// has no secret in it.
func expectProblem(err error, file, field, reason string) {
	GinkgoHelper()
	Expect(err).To(HaveOccurred())
	var d *rap.Error
	Expect(errors.As(err, &d)).To(BeTrue(), "not a *rap.Error: %v", err)
	Expect(d.File).To(Equal(file))
	Expect(d.Field).To(Equal(field))
	Expect(d.Reason).To(ContainSubstring(reason))
	Expect(err.Error()).NotTo(ContainSubstring("s3cret"))
}

var everyMode = []TableEntry{
	Entry("SkipSecrets", rap.SkipSecrets),
	Entry("FakeSecrets", rap.FakeSecrets),
	Entry("ReadSecrets", rap.ReadSecrets),
}

var _ = Describe("Resolve", func() {
	It("resolves the Telegram binding to its core policy", func() {
		got, err := resolve(engine(map[string]string{"TELEGRAM_BOT_TOKEN": secretValue}), rap.ReadSecrets, "testdata/telegram/binding.yaml")
		Expect(err).NotTo(HaveOccurred())
		Expect(got).To(HaveLen(1))
		Expect(got[0].Policy).To(Equal("core.http.token"))
		Expect(got[0].Parameters).To(Equal([]rap.Parameter{
			{Name: "rules", Value: []any{map[string]any{
				"host": "api.telegram.org", "in": []any{map[string]any{"path": true}},
				"methods": []any{"*"}, "paths": []any{"/*"}, "require": true,
			}}},
			{Name: "token", Value: secretValue, Secret: true},
		}))
	})

	It("gives the same result for a binding in its own file and in a list", func() {
		const fields = "id: api\npolicy: core.http.bearer\nparameters:\n  token: env://T\n  hosts: [api.example.com]\nmetadata: { team: a }\n"
		write(map[string]string{
			"single.yaml": bindingHead + fields,
			"list.yaml":   bindingsHead + "  - " + strings.ReplaceAll(strings.TrimSpace(fields), "\n", "\n    ") + "\n",
		})
		var results []*rap.ResolvedBinding
		for _, file := range []string{"single.yaml", "list.yaml"} {
			got, err := resolve(engine(map[string]string{"T": secretValue}), rap.ReadSecrets, file)
			Expect(err).NotTo(HaveOccurred())
			Expect(got).To(HaveLen(1))
			got[0].Source = rap.ResolvedBinding{}.Source
			results = append(results, got[0])
		}
		Expect(results[0]).To(Equal(results[1]))
	})

	DescribeTable("reports a name that two core.render.secrets bindings share", func(s rap.Secrets) {
		write(map[string]string{
			"a.yaml": bindingHead + "id: a\npolicy: core.render.secrets\nparameters: { key: s3cret-a, other: x }\n",
			"b.yaml": bindingHead + "id: b\npolicy: core.render.secrets\nparameters: { key: s3cret-b }\n",
		})
		_, err := resolve(engine(nil), s, ".")
		expectProblem(err, "b.yaml", "parameters.key", `binding "a" in a.yaml has the same name`)
	}, everyMode)

	Context("when a pointer feeds a value that is checked", func() {
		const policies = `apiVersion: rap/v1
kind: ResourceAccessPolicy
id: p
extends: core.http.token
vars:
  path: {}
  sub: {}
  port: { type: number }
  method: {}
  inPath: { type: boolean }
parameters:
  token: '{{ var "token" }}'
  rules:
    - host: '{{ .sub }}.example.com:{{ .port }}'
      paths: ['{{ .path }}', '/v1/{{ .method }}']
      methods: ['{{ .method }}']
      in: [{ path: '{{ .inPath }}' }]
`
		const pointers = "id: api\npolicy: ./p.yaml\nparameters:\n  token: env://T\n  path: env://PATH_\n  sub: env://SUB\n  port: env://PORT\n  method: env://METHOD\n  inPath: env://IN\n"
		good := map[string]string{"T": secretValue, "PATH_": "/x/*", "SUB": "api", "PORT": "8443", "METHOD": "GET", "IN": "true"}

		BeforeEach(func() {
			write(map[string]string{"p.yaml": policies, "b.yaml": bindingHead + pointers})
		})

		DescribeTable("accepts the binding", func(s rap.Secrets) {
			_, err := resolve(engine(good), s, "b.yaml")
			Expect(err).NotTo(HaveOccurred())
		}, everyMode)

		DescribeTable("checks the value once it is read", func(name, value, field, reason string) {
			env := map[string]string{name: value}
			for k, v := range good {
				if k != name {
					env[k] = v
				}
			}
			_, err := resolve(engine(env), rap.ReadSecrets, "b.yaml")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(And(ContainSubstring(field), ContainSubstring(reason), Not(ContainSubstring("s3cret"))))
		},
			Entry("path", "PATH_", "s3cret", "b.yaml:7: parameters.path", "must start with /"),
			Entry("part of a host", "SUB", "s3cret/", "p.yaml:14: parameters.rules[0].host", "sub fills only a part of this host"),
			Entry("number", "PORT", "s3cret", "b.yaml:9: parameters.port", "not a number"),
			Entry("port", "PORT", "99999999", "p.yaml:14: parameters.rules[0].host", "not a valid host"),
			Entry("method", "METHOD", "s3cret value", "b.yaml:10: parameters.method", "not a valid HTTP method"),
			Entry("boolean", "IN", "false", "b.yaml:11: parameters.inPath", "must be true"),
		)
	})

	It("still checks the values next to one from a pointer without reading it", func() {
		write(map[string]string{"b.yaml": bindingHead +
			"id: api\npolicy: core.http.bearer\nparameters: { token: env://T, header: env://H, hosts: [a.example.com], paths: [x] }\n"})
		_, err := resolve(engine(nil), rap.SkipSecrets, "b.yaml")
		expectProblem(err, "b.yaml", "parameters.paths[0]", "must start with /")
	})

	It("shows with SkipSecrets where a value would come from, and no secret", func() {
		write(map[string]string{
			"p.yaml": "apiVersion: rap/v1\nkind: ResourceAccessPolicy\nid: p\nextends: core.http.bearer\nparameters:\n" +
				"  token: '{{ var \"token\" }}'\n  hosts: ['{{ .sub }}.example.com']\n  header: '{{ var \"header\" }}'\n",
			"b.yaml": bindingHead + "id: api\npolicy: ./p.yaml\nparameters: { token: env://T, sub: env://SUB, header: env://H }\n",
		})
		got, err := resolve(engine(nil), rap.SkipSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		Expect(values(got[0])).To(And(
			HaveKeyWithValue("hosts", []any{"<env://SUB>.example.com"}),
			HaveKeyWithValue("header", "<env://H>"),
			HaveKeyWithValue("token", "<secret>"),
		))
	})

	It("keeps the shape of literal secrets when it makes them up", func() {
		write(map[string]string{"b.yaml": bindingHead +
			"id: extra\npolicy: core.render.secrets\nparameters: { tls: { cert: s3cret, ports: [77] }, key: s3cret }\n"})
		got, err := resolve(engine(nil), rap.FakeSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		Expect(values(got[0])).To(Equal(map[string]any{
			"tls": map[string]any{"cert": "fake-extra-tls", "ports": []any{1}},
			"key": "fake-extra-key",
		}))
	})
})

var _ = Describe("external resolvers", func() {
	const script = "#!/bin/sh\nprintf '%s' \"$1\"\n"
	const useIt = "id: extra\npolicy: core.render.secrets\nparameters: { key: 'x://a b & c; d' }\n"

	DescribeTable("find their command", func(command string, onPath bool) {
		write(map[string]string{
			"conf/settings.yaml": configHead + "resolvers: { x: { command: " + command + " } }\n",
			"conf/tool.sh":       script,
			"conf/bin/tool.sh":   script,
			"bin/named.sh":       script,
			"b.yaml":             bindingHead + useIt,
		})
		if onPath {
			dir, err := filepath.Abs("bin")
			Expect(err).NotTo(HaveOccurred())
			GinkgoT().Setenv("PATH", dir+":"+os.Getenv("PATH"))
		}
		e, err := rap.New(rap.Options{ConfigFile: "conf/settings.yaml"})
		Expect(err).NotTo(HaveOccurred())
		got, err := resolve(e, rap.ReadSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		Expect(values(got[0])).To(HaveKeyWithValue("key", "x://a b & c; d"))
	},
		Entry("next to the settings file", "./tool.sh", false),
		Entry("in a folder next to the settings file", "bin/tool.sh", false),
		Entry("by a bare name in PATH", "named.sh", true),
	)

	It("do not take a bare name from the folder of the settings", func() {
		write(map[string]string{
			".rap/config.yaml": configHead + "resolvers: { x: { command: tool.sh } }\n", ".rap/tool.sh": script, "b.yaml": bindingHead + useIt,
		})
		_, err := resolve(engine(nil), rap.ReadSecrets, "b.yaml")
		expectProblem(err, "b.yaml", "parameters.key", "command tool.sh")
	})

})

var _ = Describe("The ID and title of a policy", func() {
	const params = "parameters:\n  token: '{{ var \"token\" }}'\n"
	base := policyHead + "id: crm.base\ntitle: CRM\nextends: core.http.bearer\n" + params + "  hosts: ['{{ .id }}.example.com']\n"
	leaf := policyHead + "id: crm.readonly\ntitle: CRM, read only\nextends: ./base.yaml\n" + params
	const template = "{{ range .bindings }}{{ .id }} {{ .policy }} {{ .policyId }} {{ .policyTitle | default \"-\" }} {{ first .parameters.hosts }}\n{{ end }}"

	It("are those of the policy that is named, and not of the binding or of what the policy extends", func() {
		write(map[string]string{"base.yaml": base, "leaf.yaml": leaf, "t.tmpl": template, "b.yaml": bindingsHead +
			"  - { id: mine, policy: ./leaf.yaml, parameters: { token: env://T } }\n" +
			"  - { id: core, policy: core.http.bearer, parameters: { token: env://T, hosts: [a.example.com] } }\n"})
		e := engine(map[string]string{"T": secretValue})
		d, err := e.Describe(context.Background(), "./leaf.yaml", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect([]string{d.ID, d.Title}).To(Equal([]string{"crm.readonly", "CRM, read only"}))
		d, err = e.Describe(context.Background(), "core.http.bearer", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect([]string{d.ID, d.Title}).To(Equal([]string{"core.http.bearer", ""}))

		got, err := resolve(e, rap.ReadSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		const want = "mine core.http.bearer crm.readonly CRM, read only mine.example.com\ncore core.http.bearer core.http.bearer - a.example.com\n"
		Expect(e.Render(context.Background(), "t.tmpl", got, nil)).To(BeEquivalentTo(want))

		By("sending them in a profile")
		open, err := unseal(seal(e, to(key("key.txt")), "b.yaml"))
		Expect(err).NotTo(HaveOccurred())
		got, err = rap.ResolveProfile(context.Background(), rap.ProfileFile{Name: "p", Data: open}, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(e.Render(context.Background(), "t.tmpl", got, nil)).To(BeEquivalentTo(want))
	})

	It("are in the policies of a partial profile and come back with the binding", func() {
		write(map[string]string{"base.yaml": base, "leaf.yaml": leaf, "t.tmpl": template,
			"a.yaml": bindingHead + "id: mine\npolicy: ./leaf.yaml\nresolve: partial\n",
			"b.yaml": bindingHead + "id: mine\npolicy: ./leaf.yaml\nparameters: { token: env://T }\n"})
		e := engine(map[string]string{"T": secretValue})
		a := seal(e, to(key("key.txt")), "a.yaml")
		Expect(string(a.Data)).To(And(ContainSubstring("    id: crm.readonly\n    title: CRM, read only\n"), ContainSubstring("    id: crm.base\n    title: CRM\n")))
		open, err := unseal(a, seal(e, rap.SealOptions{Completes: []rap.ProfileFile{a}}, "b.yaml"))
		Expect(err).NotTo(HaveOccurred())
		got, err := rap.ResolveProfile(context.Background(), rap.ProfileFile{Name: "p", Data: open}, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(e.Render(context.Background(), "t.tmpl", got, nil)).To(BeEquivalentTo("mine core.http.bearer crm.readonly CRM, read only mine.example.com\n"))
	})

	It("are searched for secrets, as everyone can read them", func() {
		write(map[string]string{"base.yaml": base, "leaf.yaml": strings.Replace(leaf, "read only", secretValue, 1),
			"b.yaml": bindingHead + "id: mine\npolicy: ./leaf.yaml\nparameters: { token: env://T }\n",
			"a.yaml": bindingHead + "id: mine\npolicy: ./leaf.yaml\nresolve: partial\nparameters: { token: env://T }\n"})
		for file, field := range map[string]string{"b.yaml": "bindings[0].policyTitle", "a.yaml": "policies[1].title"} {
			_, err := sealFiles(engine(map[string]string{"T": secretValue}), to(key("key.txt")), file)
			expectProblem(err, file, "parameters.token", "also in "+field+" of the profile")
		}
	})

	It("cannot be the same twice in a chain", func() {
		write(map[string]string{"base.yaml": strings.Replace(base, "crm.base", "crm.readonly", 1), "leaf.yaml": leaf,
			"b.yaml": bindingHead + "id: mine\npolicy: ./leaf.yaml\nparameters: { token: env://T }\n"})
		_, err := resolve(engine(nil), rap.SkipSecrets, "b.yaml")
		expectProblem(err, "leaf.yaml", "id", "is also the ID of base.yaml, which this policy extends")
	})

	DescribeTable("give a warning if different bindings use different policies with the same ID", func(second string, want ...string) {
		write(map[string]string{"base.yaml": base, "leaf.yaml": leaf, "x/base.yaml": base, "other.yaml": strings.Replace(base, "crm.base", "other", 1), "b.yaml": bindingsHead +
			"  - { id: one, policy: ./leaf.yaml, parameters: { token: env://T } }\n" +
			"  - { id: two, policy: " + second + ", parameters: { token: env://T } }\n" +
			"  - { id: three, policy: " + second + ", parameters: { token: env://T } }\n"})
		var warnings []string
		e, err := rap.New(rap.Options{Warn: func(m string) { warnings = append(warnings, m) }, LookupEnv: func(string) (string, bool) { return secretValue, true }})
		Expect(err).NotTo(HaveOccurred())
		got, err := resolve(e, rap.SkipSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		var texts []string
		for _, w := range rap.Warnings(got) {
			texts = append(texts, w.Error())
		}
		Expect(texts).To(HaveExactElements(want))
		seal(e, to(key("key.txt")), "b.yaml")
		Expect(warnings).To(HaveExactElements(want))
	},
		Entry("the same file", "./base.yaml"),
		Entry("another ID", "./other.yaml"),
		Entry("another file", "./x/base.yaml", `x/base.yaml:3: id: is also the ID of base.yaml: binding "two" uses this policy, and binding "one" that one`),
	)
})
