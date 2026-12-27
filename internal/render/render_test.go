package render_test

import (
	"errors"
	"net/url"
	"os"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/render"
)

const secret = "s3cr3t-hunter2"

// access returns a binding that gives access with a token.
func access(id, placeholder string, metadata map[string]any) *policy.ResolvedBinding {
	return &policy.ResolvedBinding{
		Source: diag.Source{File: id + ".yaml"},
		ID:     id,
		Policy: "core.http.bearer",
		Parameters: []policy.Parameter{
			{Name: "hosts", Value: []any{"api.example.com"}},
			{Name: "placeholder", Value: placeholder},
			{Name: "token", Value: secret, Secret: true},
		},
		Metadata: metadata,
	}
}

// secrets returns a core.render.secrets binding.
func secrets(id string, data map[string]string) *policy.ResolvedBinding {
	b := &policy.ResolvedBinding{Source: diag.Source{File: id + ".yaml"}, ID: id, Policy: policy.RenderSecrets}
	for name, value := range data {
		b.Parameters = append(b.Parameters, policy.Parameter{Name: name, Value: value, Secret: true})
	}
	return b
}

func values(file string, data map[string]any) *document.Values {
	return &document.Values{Source: diag.Source{File: file}, Data: data}
}

// expectFailure renders and checks the error, which must have all parts of
// want and must not contain the secret or a part of it.
func expectFailure(text string, bindings []*policy.ResolvedBinding, files []*document.Values, want ...string) {
	GinkgoHelper()
	got, err := render.Render("dir/t.tmpl", text, bindings, files)
	Expect(err).To(HaveOccurred(), "output %q", got)
	Expect(got).To(BeNil(), "output with an error")
	var d *diag.Error
	Expect(errors.As(err, &d)).To(BeTrue(), "not a *diag.Error: %v", err)
	for _, w := range want {
		Expect(err.Error()).To(ContainSubstring(w))
	}
	for _, s := range []string{secret, "s3cr", "hunter", "czNjcjN0"} {
		Expect(err.Error()).NotTo(ContainSubstring(s), "the error contains a secret")
	}
}

// templateText names a table entry by its template.
func templateText(text, _ string) string { return text }

var _ = Describe("Render", func() {
	It("renders the example of the spec", func() {
		text, err := os.ReadFile("../../testdata/render/env.tmpl")
		Expect(err).NotTo(HaveOccurred())
		got, err := render.Render("env.tmpl", string(text), []*policy.ResolvedBinding{
			access("telegram", "0000000000:rap-telegram-placeholder", map[string]any{"envName": "TELEGRAM_BOT_TOKEN"}),
			access("github-token", "rap-github-token-placeholder", map[string]any{"team": "a"}),
			access("crm", "rap-crm-placeholder", nil),
		}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(got)).To(Equal("TELEGRAM_BOT_TOKEN=0000000000:rap-telegram-placeholder\n" +
			"GITHUB_TOKEN=rap-github-token-placeholder\n" +
			"CRM=rap-crm-placeholder\n\n"))
	})

	DescribeTable("fills a template with",
		func(text, want string) {
			bindings := []*policy.ResolvedBinding{
				access("telegram", "rap-telegram-placeholder", map[string]any{"team": "a", "nothing": nil}),
				secrets("extra", map[string]string{"password": "p@ss /+:?#%"}),
			}
			files := []*document.Values{
				values("one.yaml", map[string]any{"region": "eu", "size": 1, "nested": map[string]any{"a": 1}}),
				values("two.yaml", map[string]any{"region": "us", "nested": map[string]any{"b": []any{"x", true}}}),
			}
			got, err := render.Render("t", text, bindings, files)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(got)).To(Equal(want))
		},
		Entry("empty", ``, ``),
		Entry("id", `{{ (first .bindings).id }}`, `telegram`),
		Entry("policy", `{{ (first .bindings).policy }}`, `core.http.bearer`),
		Entry("parameters", `{{ (first .bindings).parameters.hosts | first }}`, `api.example.com`),
		Entry("parameters, secrets", `{{ hasKey (first .bindings).parameters "token" }}`, `false`),
		Entry("secrets", `{{ (first .bindings).secrets.token }}`, secret),
		Entry("secrets, others", `{{ keys (first .bindings).secrets | join "," }}`, `token`),
		Entry("metadata", `{{ (first .bindings).metadata.team }}`, `a`),
		Entry("only access", `{{ range .bindings }}{{ .id }};{{ end }}`, `telegram;`),
		Entry("value from binding", `{{ .values.password }}`, `p@ss /+:?#%`),
		Entry("value from file", `{{ .values.size }}`, `1`),
		Entry("later file wins", `{{ .values.region }}`, `us`),
		Entry("later file replaces", `{{ toJson .values.nested }}`, `{"b":["x",true]}`),
		Entry("toYaml", `{{ toYaml .values.nested }}`, "b:\n  - x\n  - true"),
		Entry("toYaml, string", `{{ toYaml "a: b" }}`, `'a: b'`),
		Entry("envName", `{{ envName "github-token" }}`, `GITHUB_TOKEN`),
		Entry("envName, other", `{{ envName "db.url" }}`, `DB_URL`),
		Entry("slim-sprig", `{{ "a" | upper | repeat 2 }}`, `AA`),
		Entry("if on missing", `{{ if .values.nope }}a{{ else }}b{{ end }}`, `b`),
		Entry("default on null", `{{ (first .bindings).metadata.nothing | default "d" }}`, `d`),
		Entry("no value in data", `{{ "<no value>" }}`, `<no value>`),
		Entry("false and zero", `{{ false }}{{ 0 }}{{ "" }}`, `false0`),
		Entry("variables", `{{ $x := .values.nope }}{{ $x = 1 }}{{ $x }}`, `1`),
	)

	It("can build a Postgres URL from any password", func() {
		const password = `p@ss w+rd/:?#%&'"\`
		b := &policy.ResolvedBinding{ID: "db", Policy: "core.db.postgres", Parameters: []policy.Parameter{
			{Name: "host", Value: "db.example.com"},
			{Name: "password", Value: password, Secret: true},
			{Name: "port", Value: 5432},
		}}
		got, err := render.Render("t", `{{ range .bindings }}postgres://app:{{ .secrets.password | urlquery | replace "+" "%20" }}@{{ .parameters.host }}:{{ .parameters.port }}/crm{{ end }}`,
			[]*policy.ResolvedBinding{b}, nil)
		Expect(err).NotTo(HaveOccurred())
		u, err := url.Parse(string(got))
		Expect(err).NotTo(HaveOccurred())
		p, _ := u.User.Password()
		Expect(p).To(Equal(password))
		Expect(u.Host).To(Equal("db.example.com:5432"))
	})

	It("does not let a template change its input", func() {
		meta := map[string]any{"nested": map[string]any{"a": "b"}, "list": []any{map[string]any{"a": "b"}}}
		const text = `{{ range .bindings }}{{ $_ := set .metadata.nested "a" "x" }}{{ $_ := set (first .metadata.list) "a" "x" }}{{ end }}`
		_, err := render.Render("t", text, []*policy.ResolvedBinding{access("a", "p", meta)}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(meta).To(Equal(map[string]any{"nested": map[string]any{"a": "b"}, "list": []any{map[string]any{"a": "b"}}}))
	})

	DescribeTable("does not have the function",
		func(name, argument string) {
			expectFailure("\n{{ "+name+` "`+argument+`" }}`, nil, nil, "dir/t.tmpl:2: ", `"`+name+`"`)
		},
		func(name, _ string) string { return name },
		Entry(nil, "env", "HOME"),
		Entry(nil, "expandenv", "$HOME"),
		Entry(nil, "getHostByName", "localhost"),
	)

	Context("when a value is missing", func() {
		DescribeTable("refuses to print it",
			func(text, want string) {
				bindings := []*policy.ResolvedBinding{{ID: "db", Policy: "core.db.postgres"}}
				expectFailure("\n"+text, bindings, nil, "dir/t.tmpl:2: ", want)
			},
			templateText,
			Entry(nil, `{{ .values.nope }}`, ".values.nope"),
			Entry(nil, `{{ .nope }}`, ".nope"),
			Entry(nil, `{{ if true }}{{ .values.nope }}{{ end }}`, ".values.nope"),
			Entry(nil, `{{ if false }}{{ else }}{{ .values.nope }}{{ end }}`, ".values.nope"),
			Entry(nil, `{{ with .bindings }}{{ $.values.nope }}{{ end }}`, "$.values.nope"),
			Entry(nil, `{{ range .bindings }}{{ .placeholder }}{{ end }}`, ".placeholder"),
			Entry(nil, `{{ range .bindings }}{{ .metadata.envName }}{{ end }}`, ".metadata.envName"),
			Entry(nil, `{{ define "x" }}{{ .values.nope }}{{ end }}{{ template "x" . }}`, ".values.nope"),
			Entry(nil, `{{ $x := .values.nope }}{{ $x }}`, "$x"),
			Entry(nil, `{{ index .values "nope" }}`, "index .values"),
			Entry(nil, `{{ .values.nope.deeper }}`, "deeper"),
			Entry(nil, `{{ .values.nope | upper }}`, "expected string"),
			Entry(nil, `{{ print .values.nope }}`, "print"),
			Entry(nil, `{{ println .values.nope }}`, "println"),
			Entry(nil, `{{ printf "%v" .values.nope }}`, "printf"),
			Entry(nil, `{{ toString .values.nope }}`, "toString"),
			Entry(nil, `{{ html .values.nope }}`, "html"),
			Entry(nil, `{{ js .values.nope }}`, "js"),
			Entry(nil, `{{ .values.nope | urlquery }}`, "urlquery"),
		)

		It("says where and what", func() {
			_, err := render.Render("t.tmpl", "a\n  {{ .values.nope }}", nil, nil)
			Expect(err).To(MatchError("t.tmpl:2: .values.nope has no value"))
		})
	})

	DescribeTable("hides secrets in the error of",
		func(text, want string) {
			bindings := []*policy.ResolvedBinding{secrets("extra", map[string]string{"s": secret})}
			expectFailure(text, bindings, nil, "dir/t.tmpl:1: ", want)
		},
		templateText,
		Entry(nil, `{{ fail .values.s }}`, "fail"),
		Entry(nil, `{{ fail (b64enc .values.s) }}`, "fail"),
		Entry(nil, `{{ fail (printf "bad: %q" .values.s) }}`, "fail"),
		Entry(nil, `{{ .values.s | trunc 6 | fail }}`, "fail"),
		Entry(nil, `{{ mustToDate "2006" .values.s }}`, "mustToDate"),
		Entry(nil, `{{ mustFromJson .values.s }}`, "mustFromJson"),
		Entry(nil, `{{ mustRegexMatch (cat "(" .values.s) "a" }}`, "mustRegexMatch"),
		Entry(nil, `{{ index .values.s 999 }}`, "index"),
		Entry(nil, `{{ urlParse (cat "http://%zz" .values.s) }}`, "urlParse"),
		Entry(nil, `{{ range .values.s }}{{ end }}`, ""),
		Entry(nil, `{{ .values.s.x }}`, "x"),
		Entry(nil, `{{ template "x" .values.s }}{{ define "x" }}{{ fail . }}{{ end }}`, "fail"),
		Entry(nil, `{{ "a>: error calling b: " | cat .values.s | fail }}`, ""),
	)

	DescribeTable("shows the message of fail if it is a literal",
		func(text, want string) { expectFailure(text, nil, nil, want) },
		Entry("in double quotes", `{{ fail "set region first" }}`, "dir/t.tmpl:1: set region first"),
		Entry("in backquotes", "{{ fail `say \"region\"` }}", `dir/t.tmpl:1: say "region"`),
	)

	It("reports a syntax error with its line", func() {
		expectFailure("a\n{{ if }}{{ end }}", nil, nil, "dir/t.tmpl:2: ", "missing value for if")
	})

	Context("when a name is used twice", func() {
		It("refuses a binding and a values file", func() {
			expectFailure("", []*policy.ResolvedBinding{secrets("one", map[string]string{"key": secret})},
				[]*document.Values{values("v.yaml", map[string]any{"key": secret})}, "one.yaml", "v.yaml", "key")
		})

		It("refuses two bindings", func() {
			expectFailure("", []*policy.ResolvedBinding{
				secrets("one", map[string]string{"key": secret}),
				secrets("two", map[string]string{"key": secret}),
			}, nil, "one.yaml", "two.yaml", "key")
		})
	})

	It("refuses a partial binding", func() {
		b := access("crm", "rap-crm-placeholder", nil)
		b.Open = []policy.Variable{{Name: "username"}}
		expectFailure("", []*policy.ResolvedBinding{b}, nil, "crm.yaml", "username", "partial")
	})

	Context("with the placeholders of two bindings", func() {
		It("accepts different ones", func() {
			_, err := render.Render("t", "", []*policy.ResolvedBinding{
				access("first", "rap-a-placeholder", nil),
				access("second", "rap-b-placeholder", nil),
			}, nil)
			Expect(err).NotTo(HaveOccurred())
		})

		DescribeTable("refuses overlapping ones",
			func(a, b string) {
				expectFailure("", []*policy.ResolvedBinding{access("first", a, nil), access("second", b, nil)}, nil,
					"first", "second", "parameters.placeholder")
			},
			Entry("prefix", "rap-a", "rap-a-b"),
			Entry("other order", "x-rap-a-x", "rap-a"),
			Entry("equal", "rap-a", "rap-a"),
		)

		It("does not show one that a secret feeds", func() {
			a := access("first", secret, nil)
			a.Parameters[1].Secret = true
			expectFailure("", []*policy.ResolvedBinding{a, access("second", secret+"x", nil)}, nil, "first", "second")
		})
	})
})
