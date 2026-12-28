package cli_test

import (
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The specs run in a copy of examples/, as one of its commands writes a file.
var _ = Describe("examples", func() {
	BeforeEach(func() {
		dir := GinkgoT().TempDir()
		Expect(os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "examples")))).To(Succeed())
		GinkgoT().Chdir(dir)
	})

	It("have a README whose commands work", func() {
		commands := 0
		for line := range strings.Lines(read("README.md")) {
			line = strings.TrimSpace(line)
			if assignment, ok := strings.CutPrefix(line, "export "); ok {
				name, value, _ := strings.Cut(assignment, "=")
				GinkgoT().Setenv(name, strings.Trim(value, "'"))
			}
			if command, ok := strings.CutPrefix(line, "rap "); ok {
				By(line)
				succeed(strings.Fields(command)...)
				commands++
			}
		}
		Expect(commands).To(BeNumerically(">", 0))

		Expect(mode("proxy.yaml")).To(Equal(os.FileMode(0o600)))
		Expect(read("proxy.yaml")).To(And(
			ContainSubstring(`secret: "made-up-telegram-token"`),
			ContainSubstring(`secret: "made-up-openrouter-key"`),
			ContainSubstring(`secret: "made-up-github-token"`),
		))
		Expect(mode("database.env")).To(Equal(os.FileMode(0o600)))
		Expect(read("database.env")).To(Equal(
			"DATABASE_URL=postgres://crm-agent:made-up%2B100%25%2Fp%40ss%3Aword%3F%23%26@db.example.com:5432/crm?sslmode=verify-full\n"))
	})

	DescribeTable("have policies that show what they need and allow", func(name, title, core, inputs, rules string) {
		Expect(succeed("show", "./policies/"+name)).To(Equal(
			title + "\n./policies/" + name + " -> " + core + "\n\n" + legend + inputs + "\nRules\n" + rules))
	},
		Entry("Telegram", "telegram.yaml", "Telegram bot  [telegram.bot]", "core.http.token", "  token  [rs]  string\n",
			`  1. ANY https://api.telegram.org/bot<token>/*
         https://api.telegram.org/file/bot<token>/*
`),
		Entry("OpenRouter", "openrouter.yaml", "OpenRouter  [openrouter]", "core.http.bearer", "  token  [rs]  string\n",
			`  1. ANY https://openrouter.ai/api/v1/*
       Authorization: Bearer <token>
`),
		Entry("GitHub", "github-pat.yaml", "GitHub with a personal access token  [github.pat]", "core.http.token", "  token  [rs]  string\n",
			`  1. ANY https://api.github.com/*
       Authorization: Bearer <token>

  2. ANY https://github.com/*
       Authorization: Basic base64(x-access-token:<token>)
`),
		Entry("a database", "crm-database.yaml", "CRM database  [crm.database]", "core.db.postgres", "  password  [rs]  string\n  username  [r-]  string\n",
			`  1. postgres://<username>:<password>@db.example.com:5432/crm
       sslmode: verify-full
`),
	)

	It("have templates that take only the bindings they are made for", func() {
		render := func(template string, bindings ...string) string {
			GinkgoHelper()
			args := []string{"render", "--fake-secrets", "--template", template}
			for _, b := range bindings {
				args = append(args, "--bindings", b)
			}
			return succeed(args...)
		}
		Expect(render("proxy.yaml.tmpl", "bindings.yaml", "database.yaml")).To(Equal(render("proxy.yaml.tmpl", "bindings.yaml")))
		Expect(render("database.env.tmpl", "bindings.yaml", "database.yaml")).To(Equal(
			"DATABASE_URL=postgres://crm-agent:fake-crm-database-password@db.example.com:5432/crm?sslmode=verify-full\n"))
	})

	It("render with made-up secrets", func() {
		Expect(succeed("render", "--bindings", "bindings.yaml", "--template", "proxy.yaml.tmpl", "--fake-secrets")).To(MatchYAML(`
credentials:
  - id: telegram
    policy: core.http.token
    clientVariable: TELEGRAM_BOT_TOKEN
    standIn: stand-in-for-telegram
    secret: fake-telegram-token
    parameters:
      rules: [{ host: api.telegram.org, methods: ["*"], paths: ["/bot<token>/*", "/file/bot<token>/*"], require: true, in: [{ path: "/bot<token>/*" }, { path: "/file/bot<token>/*" }] }]
  - id: openrouter
    policy: core.http.bearer
    clientVariable: OPENROUTER_API_KEY
    standIn: stand-in-for-openrouter
    secret: fake-openrouter-token
    parameters:
      header: Authorization
      hosts: [openrouter.ai]
      methods: ["*"]
      paths: [/api/v1/*]
      prefix: "Bearer "
      require: true
  - id: github-token
    policy: core.http.token
    clientVariable: GITHUB_TOKEN
    standIn: stand-in-for-github-token
    secret: fake-github-token-token
    parameters:
      rules:
        - { host: api.github.com, methods: ["*"], paths: ["/*"], require: true, in: [{ header: Authorization, prefix: "Bearer " }] }
        - { host: github.com, methods: ["*"], paths: ["/*"], require: true, in: [{ basic: { username: x-access-token } }] }
`))
	})
})
