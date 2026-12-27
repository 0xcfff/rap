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

	DescribeTable("have policies that ask only for a token", func(name, core, fixed string) {
		Expect(succeed("show", "./policies/"+name)).To(Equal(
			"./policies/" + name + "  ->  " + core + "\n\nFill in:\n  token   string, secret, required\n\nFixed:\n" + fixed))
	},
		Entry("Telegram", "telegram.yaml", "core.http.token", `  placeholder  0000000000:rap-{{ .id }}-placeholder
  rules        api.telegram.org, secret in the URL path
`),
		Entry("OpenRouter", "openrouter.yaml", "core.http.bearer", `  header       Authorization
  hosts        openrouter.ai
  methods      *
  paths        /api/v1/*
  placeholder  sk-or-v1-rap-{{ .id }}-placeholder
  prefix       "Bearer "
  require      true
`),
		Entry("GitHub", "github-pat.yaml", "core.http.token", `  placeholder  github_pat_rap-{{ .id }}-placeholder
  rules        api.github.com, secret in the header Authorization after "Bearer "
               github.com, secret in the password of basic authentication for user x-access-token
`),
	)

	It("have a policy for a database that leaves open who connects", func() {
		Expect(succeed("show", "./policies/crm-database.yaml")).To(Equal(`./policies/crm-database.yaml  ->  core.db.postgres

Fill in:
  password  string, secret, required
  username  string, required

Fixed:
  database  crm
  host      db.example.com
  port      5432
  sslmode   verify-full
`))
	})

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
    placeholder: "0000000000:rap-telegram-placeholder"
    secret: fake-telegram-token
    parameters:
      rules: [{ host: api.telegram.org, methods: ["*"], paths: ["/*"], require: true, in: [{ path: true }] }]
  - id: openrouter
    policy: core.http.bearer
    clientVariable: OPENROUTER_API_KEY
    placeholder: sk-or-v1-rap-openrouter-placeholder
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
    placeholder: github_pat_rap-github-token-placeholder
    secret: fake-github-token-token
    parameters:
      rules:
        - { host: api.github.com, methods: ["*"], paths: ["/*"], require: true, in: [{ header: Authorization, prefix: "Bearer " }] }
        - { host: github.com, methods: ["*"], paths: ["/*"], require: true, in: [{ basic: { username: x-access-token } }] }
`))
	})
})
