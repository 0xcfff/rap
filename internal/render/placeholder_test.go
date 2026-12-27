package render_test

import (
	"os"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/render"
)

var _ = Describe("a binding without a placeholder", func() {
	database := func() *policy.ResolvedBinding {
		return &policy.ResolvedBinding{ID: "db", Policy: "core.db.postgres", Parameters: []policy.Parameter{
			{Name: "host", Value: "db.example.com"},
			{Name: "password", Value: secret, Secret: true},
		}}
	}

	It("is skipped by the example of the spec", func() {
		text, err := os.ReadFile("../../testdata/render/env.tmpl")
		Expect(err).NotTo(HaveOccurred())
		got, err := render.Render("env.tmpl", string(text), []*policy.ResolvedBinding{
			access("telegram", "0000000000:rap-telegram-placeholder", map[string]any{"envName": "TELEGRAM_BOT_TOKEN"}),
			database(),
			access("github-token", "rap-github-token-placeholder", nil),
		}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(got)).To(Equal("TELEGRAM_BOT_TOKEN=0000000000:rap-telegram-placeholder\n" +
			"GITHUB_TOKEN=rap-github-token-placeholder\n\n"))
	})

	DescribeTable("can be told apart", func(text, want string) {
		got, err := render.Render("t", text, []*policy.ResolvedBinding{database(), access("api", "rap-api-placeholder", nil)}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(got)).To(Equal(want))
	},
		Entry("with if", `{{ range .bindings }}{{ if .placeholder }}{{ .placeholder }}{{ else }}-{{ end }};{{ end }}`, "-;rap-api-placeholder;"),
		Entry("with if not", `{{ range .bindings }}{{ if not .placeholder }}{{ .id }}{{ end }}{{ end }}`, "db"),
		Entry("with with", `{{ range .bindings }}{{ with .placeholder }}{{ . }}{{ end }}{{ end }}`, "rap-api-placeholder"),
		Entry("with hasKey", `{{ range .bindings }}{{ hasKey . "placeholder" }};{{ end }}`, "false;true;"),
	)
})
