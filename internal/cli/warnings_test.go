package cli_test

import (
	"os"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("a warning about bindings", func() {
	// warnings runs a command that must succeed and returns its warnings.
	warnings := func(args ...string) []string {
		GinkgoHelper()
		code, _, stderr := run(args...)
		Expect(code).To(Equal(0), stderr)
		var r []string
		for line := range strings.Lines(stderr) {
			text, ok := strings.CutPrefix(line, "rap "+args[0]+": warning: ")
			Expect(ok).To(BeTrue(), line)
			r = append(r, strings.TrimSuffix(text, "\n"))
		}
		return r
	}

	Context("whose policies declare variables that nothing uses", func() {
		const reason = "is declared but used nowhere: a value for it has no effect"
		BeforeEach(func() {
			write(map[string]string{
				"p/base.yaml": policyHead + "id: base\nextends: core.http.bearer\nvars:\n  note: { default: none }\n  host: {}\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: ['{{ .host }}']\n",
				"p/leaf.yaml": policyHead + "id: leaf\nextends: ./base.yaml\nvars: { more: {} }\nparameters:\n  token: '{{ var \"token\" }}'\n  host: '{{ var \"host\" }}'\n",
				"b.yaml": bindingsHead +
					"  - { id: a, policy: ./p/leaf.yaml, parameters: { token: env://T, host: a.example.com, more: x } }\n" +
					"  - { id: b, policy: ./p/leaf.yaml, parameters: { token: env://T, host: b.example.com, more: x } }\n" +
					"  - { id: c, policy: ./p/base.yaml, parameters: { token: env://T, host: c.example.com } }\n",
			})
			GinkgoT().Setenv("T", "s3cret-value")
		})
		unused := []string{"p/base.yaml:6: vars.note: " + reason, "p/leaf.yaml:5: vars.more: " + reason}

		It("names each policy of a chain once", func() {
			Expect(warnings("validate", "--bindings", "b.yaml")).To(Equal(unused))
			Expect(warnings("validate", "./p/base.yaml", "./p/base.yaml", "--bindings", "b.yaml")).To(Equal(unused))
		})

		It("is given by seal too, but not by render and show", func() {
			recipient := makeKey("key.txt")
			Expect(warnings("seal", "--bindings", "b.yaml", "-r", recipient, "--output", "out")).To(Equal(unused))
			Expect(os.WriteFile("t.tmpl", nil, 0o600)).To(Succeed())
			succeed("render", "--bindings", "b.yaml", "--template", "t.tmpl", "--output", "out2")
			succeed("show", "--bindings", "b.yaml")
		})
	})

	// Two bindings, x and y. a and b are their parameters, except the secret.
	DescribeTable("that can match the same request", func(policyA, a, policyB, b, want string) {
		secret := func(policy string) string {
			if policy == "core.http.basic" {
				return "username: s3cretary, password: env://T"
			}
			return "token: env://T"
		}
		write(map[string]string{
			"a.yaml": bindingHead + "id: x\npolicy: " + policyA + "\nparameters: { " + secret(policyA) + ", " + a + " }\n",
			"b.yaml": bindingsHead + "  - id: y\n    policy: " + policyB + "\n    parameters: { " + secret(policyB) + ", " + b + " }\n",
		})
		got := warnings("validate", "--bindings", "a.yaml", "--bindings", "b.yaml")
		if want == "" {
			Expect(got).To(BeEmpty())
			return
		}
		Expect(got).To(Equal([]string{`b.yaml:4: bindings[0]: binding "y" and binding "x" at a.yaml:1 can match the same request: ` + want}))
	},
		Entry("everything of a host", "core.http.bearer", "hosts: [api.example.com]", "core.http.bearer", "hosts: [api.example.com]",
			"api.example.com, any method, any path"),
		Entry("bearer and basic", "core.http.bearer", "hosts: [api.example.com]", "core.http.basic", "hosts: [api.example.com], methods: [GET], paths: [/a]",
			"api.example.com, method GET, path /a"),
		Entry("basic and token, in the second of the hosts and rules", "core.http.basic", "hosts: [o.example.com, api.example.com], paths: [/v1/*]",
			"core.http.token", "rules: [{ host: n.example.com }, { host: api.example.com, methods: [GET, PUT], paths: [/v1/x/*, /v1, /v2] }]",
			"api.example.com, methods GET, PUT, paths /v1/x/*, /v1"),
		Entry("several hosts", "core.http.bearer", "hosts: [a.example.com, b.example.com]", "core.http.bearer", "hosts: [b.example.com, a.example.com]",
			"a.example.com, any method, any path; b.example.com, any method, any path"),
		Entry("many paths", "core.http.bearer", "hosts: [a.example.com]", "core.http.bearer", "hosts: [a.example.com], paths: [/1, /2, /3, /4, /5]",
			"a.example.com, any method, paths /1, /2, /3 and 2 more"),
		Entry("a host in capitals and with the default port", "core.http.bearer", "hosts: [API.example.com]", "core.http.bearer", "hosts: ['api.Example.com:443']",
			"api.example.com, any method, any path"),
		Entry("an IPv6 address in two forms", "core.http.bearer", "hosts: ['2001:DB8:0::1']", "core.http.bearer", "hosts: ['[2001:db8::1]:443']",
			"2001:db8::1, any method, any path"),
		Entry("another port", "core.http.bearer", "hosts: ['a.example.com:8443']", "core.http.bearer", "hosts: [a.example.com]", ""),
		Entry("other methods", "core.http.bearer", "hosts: [a.example.com], methods: [GET]", "core.http.bearer", "hosts: [a.example.com], methods: [POST]", ""),
		Entry("other paths", "core.http.bearer", "hosts: [a.example.com], paths: [/x/*]", "core.http.bearer", "hosts: [a.example.com], paths: [/xy, /y/*]", ""),
		Entry("methods and paths that overlap only in different rules", "core.http.token",
			"rules: [{ host: a.example.com, methods: [GET], paths: [/x] }, { host: a.example.com, methods: [PUT], paths: [/y] }]",
			"core.http.bearer", "hosts: [a.example.com], methods: [GET], paths: [/y]", ""),
		Entry("the exact place of a token and any path", "core.http.token", "rules: [{ host: a.example.com, in: [{ path: '/bot<token>/*' }] }]",
			"core.http.bearer", "hosts: [a.example.com]", "a.example.com, any method, path /bot<token>/*"),
		Entry("the exact place of a token and given paths", "core.http.token", "rules: [{ host: a.example.com, paths: [/*], in: [{ path: '/bot<token>/*' }] }]",
			"core.http.bearer", "hosts: [a.example.com], paths: [/v1/*]", ""),
		Entry("exact places in both", "core.http.token", "rules: [{ host: a.example.com, in: [{ path: '/bot<token>/*' }, { path: '/file/bot<token>/*' }] }]",
			"core.http.token", "rules: [{ host: a.example.com, in: [{ path: '/file/bot<token>/x' }] }]", "a.example.com, any method, path /file/bot<token>/x"),
		Entry("exact places that exclude each other", "core.http.token", "rules: [{ host: a.example.com, in: [{ path: '/a<token>/*' }] }]",
			"core.http.token", "rules: [{ host: a.example.com, in: [{ path: '/b<token>/*' }] }]", ""),
		Entry("an exact place beside another place", "core.http.token", "rules: [{ host: a.example.com, in: [{ path: '/a<token>/*' }, { query: k }] }]",
			"core.http.bearer", "hosts: [a.example.com], paths: [/v1/*]", "a.example.com, any method, path /v1/*"),
		Entry("a path with a letter that needs no encoding", "core.http.bearer", "hosts: [a.example.com], paths: ['/%61pi/*']", "core.http.bearer", "hosts: [a.example.com], paths: ['/api/*']",
			"a.example.com, any method, path /%61pi/*"),
		Entry("a path encoded in two ways", "core.http.bearer", "hosts: [a.example.com], paths: ['/%c3%bc/x']", "core.http.bearer", "hosts: [a.example.com], paths: ['/%C3%BC/*', /ü/x]",
			"a.example.com, any method, path /%c3%bc/x"),
		Entry("an encoded text that looks like the place of a token", "core.http.token", "rules: [{ host: a.example.com, in: [{ path: '/<token>' }] }]",
			"core.http.bearer", "hosts: [a.example.com], paths: ['/%3Ctoken%3E/x']", ""),
		Entry("a value behind a pointer", "core.http.bearer", "hosts: [a.example.com], header: env://H", "core.http.bearer", "hosts: [a.example.com]",
			"a.example.com, any method, any path"),
	)

	It("leaves out what only a pointer tells and what is still open", func() {
		write(map[string]string{
			"p.yaml": policyHead + "id: p\nextends: core.http.bearer\nvars: { path: {}, sub: {}, methods: { default: ['*'] } }\nparameters:\n" +
				"  token: '{{ var \"token\" }}'\n  hosts: ['{{ .sub }}.example.com', b.example.com]\n  paths: ['{{ .path }}', /b]\n  methods: '{{ .methods }}'\n",
			"b.yaml": bindingsHead +
				"  - { id: x, policy: ./p.yaml, parameters: { token: env://T, sub: env://SUB, path: env://P } }\n" +
				"  - { id: y, policy: ./p.yaml, parameters: { token: env://T, sub: env://SUB, path: env://P } }\n",
			"open.yaml": bindingHead + "id: z\npolicy: ./p.yaml\nresolve: partial\nparameters: { sub: a, path: /b }\n",
		})
		want := []string{`b.yaml:5: bindings[1]: binding "y" and binding "x" at b.yaml:4 can match the same request: b.example.com, any method, path /b`}
		Expect(warnings("validate", "--bindings", "b.yaml", "--bindings", "open.yaml")).To(Equal(want))
		for name, value := range map[string]string{"T": "s3cret-value", "SUB": "s3cret-sub", "P": "/s3cret-path"} {
			GinkgoT().Setenv(name, value)
		}
		Expect(warnings("seal", "--bindings", "b.yaml", "--bindings", "open.yaml", "-r", makeKey("key.txt"), "--output", "out")).To(Equal(want))
	})

	It("does not show a host that a secret feeds", func() {
		write(map[string]string{
			"p.yaml": policyHead + "id: p\nextends: core.http.bearer\nvars: { path: { secret: true } }\nparameters:\n" +
				"  token: '{{ var \"token\" }}'\n  hosts: [a.example.com]\n  paths: ['/{{ .path }}']\n",
			"b.yaml": bindingsHead + "  - { id: x, policy: ./p.yaml, parameters: { token: env://T, path: env://T } }\n" +
				"  - { id: y, policy: ./p.yaml, parameters: { token: env://T, path: env://T } }\n",
		})
		GinkgoT().Setenv("T", "s3cret-value")
		GinkgoT().Setenv("SOPS_AGE_KEY_FILE", "key.txt")
		Expect(warnings("seal", "--bindings", "b.yaml", "-r", makeKey("key.txt"), "--output", "sealed.yaml")).To(BeEmpty())
		succeed("unseal", "--profile", "sealed.yaml", "--output", "open.yaml")
		Expect(warnings("validate", "--profile", "sealed.yaml")).To(BeEmpty())
		Expect(warnings("validate", "--profile", "open.yaml")).To(BeEmpty())
	})

	It("does not take one policy for two if its path is written in two ways", func() {
		write(map[string]string{"p/p.yaml": telegramPolicy, "b/a.yaml": bindingHead + "id: a\npolicy: ../p/p.yaml\nparameters: { token: env://T }\nresolve: partial\n"})
		here, err := os.Getwd()
		Expect(err).NotTo(HaveOccurred())
		Expect(os.Symlink("p", "link")).To(Succeed())
		Expect(os.WriteFile("b.yaml", []byte(bindingHead+"id: b\npolicy: ./link/p.yaml\nresolve: partial\n"), 0o600)).To(Succeed())
		same := "api.telegram.org, any method, any path"
		Expect(warnings("validate", "--bindings", "b/a.yaml", "--bindings", "b.yaml")).To(ConsistOf(ContainSubstring(same)))
		Expect(warnings("validate", "./p/p.yaml", "--bindings", here+"/b/a.yaml", "--bindings", "b.yaml")).To(ConsistOf(ContainSubstring(same)))
	})

	It("compares the bindings of a completed profile with each other", func() {
		write(map[string]string{
			"first.yaml": bindingsHead +
				"  - { id: x, policy: core.http.bearer, parameters: { token: env://T, hosts: [a.example.com] } }\n" +
				"  - { id: y, policy: core.http.bearer, resolve: partial }\n",
			"second.yaml": bindingHead + "id: y\npolicy: core.http.bearer\nparameters: { token: env://T, hosts: [a.example.com], paths: [/y] }\n",
		})
		GinkgoT().Setenv("T", "s3cret-value")
		recipient := makeKey("key.txt")
		Expect(warnings("seal", "--bindings", "first.yaml", "-r", recipient, "--output", "first.profile")).To(BeEmpty())
		const shared = " can match the same request: a.example.com, any method, path /y"
		Expect(warnings("seal", "--profile", "first.profile", "--bindings", "second.yaml", "-r", recipient, "--output", "second.profile")).To(
			ConsistOf(MatchRegexp(`^second.yaml:1: binding "y" and binding "x" at first.profile:\d+` + shared + "$")))
	})

	It("tells of a profile with bindings that conflict", func() {
		write(map[string]string{"b.yaml": bindingsHead +
			"  - { id: x, policy: core.http.bearer, parameters: { token: env://T, hosts: [a.example.com] } }\n" +
			"  - { id: y, policy: core.http.bearer, parameters: { token: env://T, hosts: [a.example.com] } }\n"})
		GinkgoT().Setenv("T", "s3cret-value")
		Expect(warnings("seal", "--bindings", "b.yaml", "-r", makeKey("key.txt"), "--output", "sealed.yaml")).To(HaveLen(1))
		Expect(warnings("validate", "--profile", "sealed.yaml")).To(ConsistOf(
			MatchRegexp(`^sealed.yaml:\d+: bindings\[1\]: binding "y" and binding "x" at sealed.yaml:\d+ can match the same request: a.example.com, any method, any path$`)))
	})

	Context("whose secrets for templates look like pointers without a resolver", func() {
		reason := func(scheme string) string {
			return "looks like a pointer, but no resolver for " + scheme + ":// is in the settings, looked for in "
		}
		used := "; the text itself is used as the secret"
		BeforeEach(func() {
			write(map[string]string{
				".rap/config.yaml": configHead + "resolvers: { known: { command: ./known.sh } }\n",
				".rap/known.sh":    "#!/bin/sh\necho made-up\n",
				"b.yaml": bindingHead + "id: extra\npolicy: core.render.secrets\nparameters:\n" +
					"  typo: evn://s3cret\n" +
					"  capitals: ENV://s3cret\n" +
					"  list: [plain, { inner: 'vautl://s3cret' }]\n" +
					"  right: known://x\n" +
					"  database: postgres://user:s3cret@db.example.com/crm\n" +
					"  driver: postgresql+psycopg://user:s3cret@db.example.com/crm\n" +
					"  url: https://user:s3cret@example.com\n" +
					"  text: see evn://s3cret\n",
				"t.tmpl": "{{ .values.typo }}",
			})
			Expect(os.Chmod(".rap/known.sh", 0o700)).To(Succeed())
		})
		expected := And(HaveLen(3),
			ContainElement(And(HavePrefix("b.yaml:7: parameters.capitals: "+reason("ENV")), HaveSuffix(used), Not(ContainSubstring("s3cret")))),
			ContainElement(And(HavePrefix("b.yaml:6: parameters.typo: "+reason("evn")), HaveSuffix(used), Not(ContainSubstring("s3cret")))),
			ContainElement(And(HavePrefix("b.yaml:8: parameters.list[1].inner: "+reason("vautl")), HaveSuffix(used), Not(ContainSubstring("s3cret")))))

		It("names field and scheme in validate, render and seal, and uses the text", func() {
			Expect(warnings("validate", "--bindings", "b.yaml")).To(expected)
			Expect(warnings("render", "--bindings", "b.yaml", "--template", "t.tmpl", "--output", "out")).To(expected)
			Expect(read("out")).To(Equal("evn://s3cret"))
			Expect(warnings("render", "--bindings", "b.yaml", "--template", "t.tmpl", "--fake-secrets")).To(expected)
			Expect(warnings("seal", "--bindings", "b.yaml", "-r", makeKey("key.txt"), "--output", "sealed")).To(expected)
		})

		It("names those that complete a profile, but not those that are left out", func() {
			Expect(os.WriteFile("a.yaml", []byte(bindingHead+"id: extra\npolicy: core.render.secrets\nresolve: partial\nparameters: { typo: x }\n"), 0o600)).To(Succeed())
			recipient := makeKey("key.txt")
			succeed("seal", "--bindings", "a.yaml", "-r", recipient, "--output", "a.profile")
			Expect(warnings("seal", "--profile", "a.profile", "-r", recipient, "--bindings", "b.yaml", "--output", "b.profile")).To(
				ConsistOf(HavePrefix("b.yaml:7: parameters.capitals: "), HavePrefix("b.yaml:8: parameters.list[1].inner: "+reason("vautl"))))
		})
	})

	It("tells of a binding to core.render.secrets that names no secret", func() {
		write(map[string]string{
			"b.yaml":    bindingHead + "id: extra\npolicy: core.render.secrets\n",
			"open.yaml": bindingHead + "id: later\npolicy: core.render.secrets\nresolve: partial\n",
		})
		Expect(warnings("validate", "--bindings", "b.yaml", "--bindings", "open.yaml")).To(Equal([]string{
			"b.yaml:1: has no parameters: without them, a binding to core.render.secrets gives templates nothing"}))
	})
})
