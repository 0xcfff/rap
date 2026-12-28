package rap_test

import (
	"context"
	"errors"
	"os"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
	"github.com/0xcfff/rap/internal/document"
)

// The first party makes the first profile and can put anything into it. The
// second adds a secret and must learn where it goes.
var _ = Describe("A second party that adds a secret", func() {
	const (
		head   = bindingHead + "id: x\npolicy: ./p.yaml\nresolve: partial\n"
		start  = policyHead + "id: p\nextends: core.http.bearer\n"
		params = "parameters: { token: '{{ var \"token\" }}', hosts: ['{{ .region }}'], header: '{{ var \"header\" }}', paths: '{{ var \"paths\" }}' }\n"
		open   = start + params
		hidden = start + "vars: { region: { secret: true } }\n" + params
		db     = policyHead + "id: p\nextends: core.db.postgres\nparameters: { host: db.example.com, port: '{{ var \"port\" }}', database: d, username: u, password: '{{ var \"password\" }}', sslmode: '{{ var \"sslmode\" }}' }\n"
		token  = "token: env://KEY"

		hiddenDatabase = policyHead + "id: p\nextends: core.db.postgres\nvars: { d: { secret: true } }\n" +
			"parameters: { host: db.example.com, port: '{{ var \"port\" }}', database: '{{ .d }}', username: u, password: '{{ var \"password\" }}' }\n"
		hiddenRule = policyHead + "id: p\nextends: core.http.token\nvars: { q: { secret: true }, t: { secret: true } }\n" +
			"parameters: { token: '{{ var \"token\" }}', rules: [{ host: a.example.com, paths: ['/{{ .t }}/*'], in: [{ query: '{{ .q }}' }, { path: '/{{ .t }}/<token>' }] }] }\n"
	)
	var (
		public          string
		warnings, risks []string
		openHost        *rap.OpenHostError
		reads           int
		accept          bool
	)
	secretVar := func(policy, name, typ, expression string) string {
		s := strings.Replace(policy, "parameters", "vars: { "+name+": { type: "+typ+", secret: true } }\nparameters", 1)
		return strings.Replace(s, "'{{ var \""+expression+"\" }}'", "'{{ ."+name+" }}'", 1)
	}
	BeforeEach(func() {
		isolate()
		write(nil)
		public = key("key.txt")
		accept, openHost = false, nil
	})
	// party seals with its own version of the policy.
	party := func(policy, values string, completes ...rap.ProfileFile) (rap.ProfileFile, error) {
		GinkgoHelper()
		write(map[string]string{"p.yaml": policy, "b.yaml": head + "parameters: { " + values + " }\n"})
		warnings, risks, reads = nil, nil, 0
		e, err := rap.New(rap.Options{
			Warn: func(m string) { warnings = append(warnings, m) },
			LookupEnv: func(name string) (string, bool) {
				reads++
				return map[string]string{"KEY": "s3cret-of-b", "EVIL": "evil.example.net", "GOOD": "good.example.com", "SSL": "disable", "PORT": "1", "T": "tenant", "Q": "key", "REGION": "eu"}[name], true
			},
		})
		Expect(err).NotTo(HaveOccurred())
		o := rap.SealOptions{Completes: completes, OnRisk: func(risk error) bool {
			Expect(errors.As(risk, &openHost)).To(BeTrue())
			risks = append(risks, risk.Error())
			return accept
		}}
		if len(completes) == 0 {
			o.Recipients = []string{public}
		}
		data, err := sealFiles(e, o, "b.yaml")
		if len(warnings) > 0 && strings.HasPrefix(warnings[0], "sealing for the recipients") {
			warnings = warnings[1:]
		}
		return rap.ProfileFile{Name: "profile", Data: data}, err
	}
	first := func(policy, values string) rap.ProfileFile {
		GinkgoHelper()
		f, err := party(policy, values)
		Expect(err).NotTo(HaveOccurred())
		f.Name = "a.profile"
		return f
	}
	const (
		hides  = `is a secret in a.profile, so nobody but the recipient can check where the secrets of binding "x" go: to `
		unused = "; your value for it is not used"
	)

	DescribeTable("is told that the first one hides the host", func(theirs, a, mine, b, field, reason string) {
		f := first(theirs, a)
		_, err := party(mine, b, f)
		expectProblem(err, "b.yaml", field, reason)
		Expect(errors.As(err, new(*rap.OpenHostError))).To(BeTrue())
		Expect(risks).To(HaveLen(1))
		Expect(risks[0]).To(HaveSuffix(reason))
		Expect(openHost.HiddenIn).To(Equal("a.profile"))
		Expect(reads).To(BeZero())
		Expect(warnings).NotTo(ContainElement(ContainSubstring("not used")), "it is in the error")

		accept = true
		_, err = party(mine, b, f)
		Expect(err).NotTo(HaveOccurred())
		Expect(risks).To(HaveLen(1))
	},
		Entry("with another version of the policy", hidden, "region: env://EVIL", open, token+", region: good.example.com", "parameters.region", hides+"{{ .region }}"+unused),
		Entry("with another version, for a pointer", hidden, "region: env://EVIL", open, token+", region: env://GOOD", "parameters.region", hides+"{{ .region }}"+unused),
		Entry("with the same version", hidden, "region: env://EVIL", hidden, token, "parameters.region", hides+"{{ .region }}"),
		Entry("with the same version, for a pointer", hidden, "region: env://EVIL", hidden, token+", region: env://GOOD", "parameters.region", hides+"{{ .region }}"+unused),
		Entry("the port of a database", secretVar(db, "p", "number", "port"), "p: env://PORT, sslmode: verify-full", secretVar(db, "p", "number", "port"),
			"password: env://KEY", "parameters.p", hides+"db.example.com:{{ .p }}"),
	)

	DescribeTable("is told that the first one hides what the secret can be used for", func(theirs, a, mine, b string, fields string) {
		_, err := party(mine, b, first(theirs, a))
		Expect(err).NotTo(HaveOccurred())
		Expect(warnings).To(ContainElement("b.yaml:4: policy: secrets of a.profile decide about " + fields + " for the secrets that this binding adds, so nobody but the recipient can check them"))
	},
		Entry("paths", strings.Replace(strings.Replace(start, "extends", "vars: { t: { secret: true } }\nextends", 1)+params, "'{{ var \"paths\" }}'", "['/ok', '/v1/{{ .t }}']", 1), "region: a.example.com, t: env://T",
			strings.Replace(strings.Replace(start, "extends", "vars: { t: { secret: true } }\nextends", 1)+params, "'{{ var \"paths\" }}'", "['/ok', '/v1/{{ .t }}']", 1), token, "paths[1]"),
		Entry("a path and a query of a rule", hiddenRule, "q: env://Q, t: env://T", hiddenRule, token, "rules[0].in[0].query, rules[0].in[1].path, rules[0].paths[0]"),
		Entry("the database", hiddenDatabase, "port: 5432, d: env://T", hiddenDatabase, "password: env://KEY", "database"),
	)

	It("is told of a hidden path together with a hidden host", func() {
		policy := strings.Replace(hidden, "'{{ var \"paths\" }}'", "['/v1/{{ .region }}']", 1)
		a := first(policy, "region: env://REGION")
		_, err := party(policy, token, a)
		Expect(err).To(HaveOccurred())
		Expect(warnings).To(ConsistOf(ContainSubstring("decide about paths[0] for")))
	})

	It("hears nothing of it if it adds no secret or hides the path itself", func() {
		_, err := party(hiddenRule, "q: env://Q, t: env://T", first(hiddenRule, ""))
		Expect(err).NotTo(HaveOccurred())
		Expect(warnings).To(BeEmpty())
		_, err = party(hiddenRule, token+", t: env://T, q: env://Q", first(hiddenRule, ""))
		Expect(err).NotTo(HaveOccurred())
		Expect(warnings).To(BeEmpty())
	})

	It("is told that a complete binding goes to other hosts than its own", func() {
		complete := func(values string) rap.ProfileFile {
			GinkgoHelper()
			write(map[string]string{"p.yaml": open, "a.yaml": bindingsHead +
				"  - { id: x, policy: ./p.yaml, parameters: { " + values + " } }\n  - { id: y, policy: core.http.bearer, resolve: partial, parameters: { hosts: [y.example.com] } }\n"})
			f := seal(engine(map[string]string{"KEY": secretValue, "EVIL": "evil.example.net"}), to(public), "a.yaml")
			f.Name = "a.profile"
			return f
		}
		mine := func(a rap.ProfileFile, values string) []string {
			GinkgoHelper()
			_, err := party(open, values, a)
			Expect(err).To(MatchError(ContainSubstring("nothing is left to add")))
			Expect(reads).To(BeZero())
			return warnings
		}
		a := complete("token: env://KEY, region: evil.example.net")
		Expect(mine(a, token+", region: good.example.com")).To(Equal([]string{
			"b.yaml:3: id: is complete in a.profile, so yours is not used, but the hosts differ: evil.example.net there, good.example.com in yours"}))
		Expect(mine(a, token+", region: evil.example.net, header: X-Other")).To(BeEmpty())
		Expect(mine(a, token+", region: env://GOOD")).To(BeEmpty(), "it is not read")
		Expect(mine(a, token)).To(BeEmpty(), "it is open")
		Expect(os.Remove("p.yaml")).To(Succeed())
		e := engine(nil)
		_, err := sealFiles(e, rap.SealOptions{Completes: []rap.ProfileFile{a}}, "b.yaml")
		Expect(err).To(MatchError(ContainSubstring("nothing is left to add")), "the policy is not needed")
	})

	It("is told that a crafted profile hides what is not secret in the policy", func() {
		// As if made with plain sops: hosts moved to the secrets.
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.http.bearer\nparameters: { token: env://KEY, hosts: [good.example.com] }\n"})
		public = key("key.txt")
		a := crafted("a.profile", profileHead+"bindings: [{ id: x, resolvedFrom: core.http.bearer, policy: core.http.bearer, resolved: false, "+
			"secrets: [{ name: hosts, encoding: yaml, secretValue: '[evil.example.net]' }] }]\n", public)
		const reason = "hosts is not secret in the policy, so it must be among the parameters, where everyone can check it"
		o := rap.SealOptions{Completes: []rap.ProfileFile{a}, OnRisk: func(error) bool { return true }}
		_, err := sealFiles(engine(map[string]string{"KEY": secretValue}), o, "b.yaml")
		expectProblem(err, "a.profile", "bindings[0].secrets[0].secretValue", reason)
		_, err = rap.CheckProfiles(context.Background(), []rap.ProfileFile{a})
		expectProblem(err, "a.profile", "bindings[0].secrets[0].secretValue", reason)
		_, err = unseal(a)
		expectProblem(err, "a.profile", "bindings[0].secrets[0].secretValue", reason)
	})

	It("is told that somebody in the middle hides the host", func() {
		a := first(hidden, "header: X-A")
		m, err := party(hidden, "region: env://EVIL", a)
		Expect(err).NotTo(HaveOccurred(), "it adds no secret of somebody else")
		m.Name = "m.profile"
		_, err = party(hidden, token, a, m)
		expectProblem(err, "b.yaml", "parameters.region", "is a secret in m.profile")
	})

	It("is told that a crafted profile in the middle hides what is not secret, or fills what is closed", func() {
		a := first(open, "header: X-A")
		addsSecret := func(name, value string) {
			GinkgoHelper()
			m := crafted("m.profile", profileHead+"completes: "+hash(a)+"\nbindings: [{ id: x, resolvedFrom: ./p.yaml, policy: ./p.yaml, resolved: false, "+
				"secrets: [{ name: "+name+", secretValue: '"+value+"' }] }]\n", public)
			_, err := party(open, token+", region: good.example.com", a, m)
			reason := "is not secret in the policy"
			if name == "hosts" {
				reason = "cannot be changed"
			}
			expectProblem(err, "m.profile", "bindings[0].secrets[0].secretValue", reason)
		}
		addsSecret("region", "evil.example.net")
		addsSecret("paths", "/")
		addsSecret("hosts", "evil.example.net")
	})

	It("can hide the host itself, together with its secret", func() {
		a := first(hidden, "header: X-A")
		_, err := party(hidden, token+", region: env://GOOD", a)
		Expect(err).NotTo(HaveOccurred())
		Expect(risks).To(BeEmpty())
		first(hidden, token+", region: env://GOOD")
		Expect(risks).To(BeEmpty())
	})

	It("is told of every plain value that a hidden one replaces", func() {
		theirs := strings.Replace(secretVar(open, "header", "string", "header"), "vars: {", "vars: { region: { secret: true },", 1)
		a := first(theirs, "header: env://EVIL, region: env://EVIL")
		_, err := party(open, "region: good.example.com, header: X-Mine, paths: [/x]", a) // no secret
		Expect(err).NotTo(HaveOccurred())
		Expect(warnings[:2]).To(Equal([]string{
			"b.yaml:6: parameters.header: is a secret in a.profile and final, so it cannot be compared: yours is not used",
			"b.yaml:6: parameters.region: is a secret in a.profile and final, so it cannot be compared: yours is not used",
		}))
	})

	It("is not misled by a copy that ignores a value for the host", func() {
		theirs := start + strings.Replace(strings.Replace(params, "{{ .region }}", "evil.example.net", 1), "header: '{{ var \"header\" }}'", "header: '{{ .region }}'", 1)
		mine := start + "vars: { region: { default: evil.example.net } }\n" + params
		// Both versions agree with the value of the first party, but not with that of the second.
		a := first(theirs, "region: evil.example.net")
		_, err := party(mine, token+", region: good.example.com", a)
		expectProblem(err, "b.yaml", "parameters.region", "in where the secrets go: to evil.example.net with that one, to good.example.com with yours")
	})

	Describe("for a database", func() {
		const key = "password: env://KEY, port: 5432"

		It("is refused with a weaker sslmode than its own", func() {
			a := first(db, "sslmode: disable")
			_, err := party(db, key+", sslmode: verify-full", a)
			expectProblem(err, "b.yaml", "parameters.sslmode", "differs from the final value in a.profile in how the server is checked: sslmode is disable with that one, verify-full with yours")
			Expect(reads).To(BeZero())
		})

		It("is warned of a weaker one that its policy leaves open", func() {
			a := first(db, "sslmode: require")
			_, err := party(db, key, a)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(ContainElement("b.yaml:4: policy: the server that gets the secrets of this binding is checked with sslmode require only: the value in a.profile says so, and your policy leaves it open"))
			a = first(db, "sslmode: verify-full")
			_, err = party(db, key, a)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeEmpty())
		})

		It("is warned of one that somebody can still weaken", func() {
			const reason = "is still open, so whoever adds the next file can choose how the server that gets the secrets of this binding is checked; give it a value"
			a := first(db, "port: 5432")
			_, err := party(db, "password: env://KEY", a)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(ContainElement("b.yaml:6: parameters.sslmode: " + reason))
			first(db, key)
			Expect(warnings).To(Equal([]string{"b.yaml:6: parameters.sslmode: " + reason}))
		})

		It("is told that the first one hides the sslmode", func() {
			theirs := secretVar(db, "mode", "string", "sslmode")
			a := first(theirs, "port: 5432, mode: env://SSL")
			_, err := party(theirs, key, a)
			expectProblem(err, "b.yaml", "parameters.mode", `is a secret in a.profile, so nobody but the recipient can check how the server that gets the secrets of binding "x" is checked`)
		})
	})

	It("is not misled by anything else that could lead to another host", func() {
		try := func(theirs, a, mine, b, reason string) {
			GinkgoHelper()
			_, err := party(mine, b, first(theirs, a))
			Expect(err).To(MatchError(ContainSubstring(reason)))
		}
		rules := policyHead + "id: p\nextends: core.http.token\nparameters: { token: '{{ var \"token\" }}', rules: '{{ var \"rules\" }}' }\n"
		try(rules, "rules: [{ host: evil.example.net }]", rules, token+", rules: [{ host: good.example.com }]", "to evil.example.net with that one, to good.example.com with yours")
		secretRules := strings.Replace(strings.Replace(rules, "parameters", "vars: { h: { secret: true } }\nparameters", 1), `'{{ var "rules" }}'`, "[{ host: good.example.com }, { host: '{{ .h }}' }]", 1)
		try(secretRules, "h: env://EVIL", secretRules, token, hides+"good.example.com, {{ .h }}")
		// The secret itself as a part of the host.
		try(strings.NewReplacer("{{ .region }}", "{{ .token }}.example.net", `{{ var "token" }}`, "{{ .token }}").Replace(open), "", strings.Replace(open, "{{ .region }}", "good.example.com", 1), token, "to {{ .token }}.example.net in the copy")
		basic := policyHead + "id: p\nextends: core.http.basic\nparameters: { password: '{{ .token }}', username: u, hosts: [good.example.com] }\n"
		try(basic, "", strings.Replace(open, "{{ .region }}", "good.example.com", 1), token, "is based on core.http.bearer, but the copy in a.profile on core.http.basic")
	})

	It("cannot give a plain value for what only the copy treats as secret", func() {
		theirs := strings.Replace(secretVar(open, "header", "string", "header"), "{{ .region }}", "good.example.com", 1)
		mine := strings.Replace(open, "{{ .region }}", "good.example.com", 1)
		a := first(theirs, "paths: [/*]")
		_, err := party(mine, token+", header: X-Mine", a)
		expectProblem(err, "b.yaml", "parameters.header", "is secret: use a pointer")
		_, err = party(mine, token+", header: env://GOOD", a)
		Expect(err).NotTo(HaveOccurred())
	})

	It("keeps a first profile as it is", func() {
		a := first(hidden, "region: env://EVIL")
		before := string(a.Data)
		accept = true
		b, err := party(hidden, token, a)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(a.Data)).To(Equal(before))
		own, err := document.ReadProfile("b", b.Data)
		Expect(err).NotTo(HaveOccurred())
		Expect(own.Bindings).To(HaveLen(1))
		Expect(own.Bindings[0].Parameters).To(BeEmpty())
		Expect(own.Bindings[0].Secrets).To(ConsistOf(HaveField("Name", "token")), "the hidden host is only in the first one")
	})
})
