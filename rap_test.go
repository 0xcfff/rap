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
	return e.Resolve(context.Background(), paths, s)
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
			{Name: "placeholder", Value: "0000000000:rap-telegram-placeholder"},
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
      paths: ['{{ .path }}', '/v1{{ .path }}']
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
			Entry("part of a host", "SUB", "s3cret/", "p.yaml:13: parameters.rules[0].host", "not a valid host"),
			Entry("number", "PORT", "s3cret", "b.yaml:9: parameters.port", "not a number"),
			Entry("port", "PORT", "99999999", "p.yaml:13: parameters.rules[0].host", "not a valid host"),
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
			"p.yaml": "apiVersion: rap/v1\nkind: ResourceAccessPolicy\nextends: core.http.bearer\nparameters:\n" +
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

	It("warns about a folder without bindings and names it", func() {
		write(map[string]string{
			"empty/notes.txt":    "",
			"list/b.yaml":        "apiVersion: rap/v1\nkind: PolicyBindings\nbindings: []\n",
			"full/b.yaml":        bindingHead + "id: extra\npolicy: core.render.secrets\n",
			"empty/below/b.yaml": bindingHead + "id: below\npolicy: core.render.secrets\n",
		})
		var warnings []string
		e, err := rap.New(rap.Options{Warn: func(message string) { warnings = append(warnings, message) }})
		Expect(err).NotTo(HaveOccurred())
		got, err := resolve(e, rap.SkipSecrets, "empty", "full", "list")
		Expect(err).NotTo(HaveOccurred())
		Expect(got).To(HaveLen(1))
		Expect(warnings).To(HaveExactElements(HavePrefix("empty: "), HavePrefix("list: ")))
	})
})

var _ = Describe("external resolvers", func() {
	const script = "#!/bin/sh\nprintf '%s' \"$1\"\n"
	const useIt = "id: extra\npolicy: core.render.secrets\nparameters: { key: 'x://a b & c; d' }\n"

	DescribeTable("find their command", func(command string, onPath bool) {
		write(map[string]string{
			"conf/rap.yaml":    configHead + "resolvers: { x: { command: " + command + " } }\n",
			"conf/tool.sh":     script,
			"conf/bin/tool.sh": script,
			"bin/named.sh":     script,
			"b.yaml":           bindingHead + useIt,
		})
		if onPath {
			dir, err := filepath.Abs("bin")
			Expect(err).NotTo(HaveOccurred())
			GinkgoT().Setenv("PATH", dir+":"+os.Getenv("PATH"))
		}
		e, err := rap.New(rap.Options{ConfigFile: "conf/rap.yaml"})
		Expect(err).NotTo(HaveOccurred())
		got, err := resolve(e, rap.ReadSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		Expect(values(got[0])).To(HaveKeyWithValue("key", "x://a b & c; d"))
	},
		Entry("next to rap.yaml", "./tool.sh", false),
		Entry("in a folder next to rap.yaml", "bin/tool.sh", false),
		Entry("by a bare name in PATH", "named.sh", true),
	)

	It("do not take a bare name from the folder of rap.yaml", func() {
		write(map[string]string{
			"rap.yaml": configHead + "resolvers: { x: { command: tool.sh } }\n", "tool.sh": script, "b.yaml": bindingHead + useIt,
		})
		_, err := resolve(engine(nil), rap.ReadSecrets, "b.yaml")
		expectProblem(err, "b.yaml", "parameters.key", "command tool.sh")
	})

	It("take ./ from the current folder's rap.yaml", func() {
		write(map[string]string{
			"rap.yaml": configHead + "resolvers: { x: { command: ./tool.sh } }\n", "tool.sh": script, "b.yaml": bindingHead + useIt,
		})
		_, err := resolve(engine(nil), rap.ReadSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
	})
})

var _ = Describe("Render", func() {
	It("does not compare placeholders that are made up", func() {
		write(map[string]string{
			"p.yaml": "apiVersion: rap/v1\nkind: ResourceAccessPolicy\nextends: core.http.bearer\nvars: { n: { type: number } }\n" +
				"parameters: { token: '{{ var \"token\" }}', hosts: [a.example.com], placeholder: 'p-{{ .n }}' }\n",
			"b.yaml": bindingsHead +
				"  - { id: a, policy: ./p.yaml, parameters: { token: env://A, n: env://N } }\n" +
				"  - { id: b, policy: ./p.yaml, parameters: { token: env://A, n: env://M } }\n",
			"t.tmpl": "{{ range .bindings }}{{ .placeholder }} {{ .secrets.token }}\n{{ end }}",
		})
		render := func(e *rap.Engine, s rap.Secrets) (string, error) {
			got, err := resolve(e, s, "b.yaml")
			Expect(err).NotTo(HaveOccurred())
			out, err := e.Render(context.Background(), "t.tmpl", got, nil)
			return string(out), err
		}
		out, err := render(engine(nil), rap.FakeSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal("p-1 fake-a-token\np-1 fake-b-token\n"))

		_, err = render(engine(map[string]string{"A": "x", "N": "5", "M": "5"}), rap.ReadSecrets)
		expectProblem(err, "b.yaml", "bindings[1].parameters.placeholder", "is equal to")
	})
})
