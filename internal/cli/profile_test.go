package cli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/cli"
)

// makeKey does what age-keygen does: it writes a private key and returns the
// public one.
func makeKey(file string) string {
	GinkgoHelper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // the usual kind of age key; the deprecation only recommends the newer hybrid kind
	Expect(err).NotTo(HaveOccurred())
	Expect(os.WriteFile(file, []byte(id.String()+"\n"), 0o600)).To(Succeed())
	return id.Recipient().String()
}

// pipe is succeed with something on stdin.
func pipe(stdin string, args ...string) string {
	GinkgoHelper()
	var out, errs bytes.Buffer
	code := cli.Run(context.Background(), cli.Invocation{
		Args: args, Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errs,
		IsTerminal: func(*os.File) bool { return false },
	})
	Expect(errs.String()).To(BeEmpty())
	Expect(code).To(Equal(0))
	return out.String()
}

// fail runs a command that must end with the given code and no output. It
// returns stderr.
func fail(want int, args ...string) string {
	GinkgoHelper()
	code, stdout, stderr := run(args...)
	Expect(code).To(Equal(want), stderr)
	Expect(stdout).To(BeEmpty())
	return stderr
}

var _ = Describe("profiles", func() {
	var recipient string
	BeforeEach(func() {
		write(map[string]string{
			"policies/telegram.yaml": telegramPolicy,
			"agent1/telegram.yaml":   telegramBinding + "metadata: { envName: BOT }\n",
			"agent.env.tmpl":         envTemplate,
			"secrets.tmpl":           secretsTemplate,
		})
		recipient = makeKey("key.txt")
		// Nobody's own keys take part.
		home := GinkgoT().TempDir()
		GinkgoT().Setenv("HOME", home)
		GinkgoT().Setenv("XDG_CONFIG_HOME", home)
		GinkgoT().Setenv("SOPS_AGE_KEY_FILE", "key.txt")
		GinkgoT().Setenv("TELEGRAM_BOT_TOKEN", "s3cret-value")
	})
	sealed := func() {
		GinkgoHelper()
		Expect(succeed("seal", "--bindings", "agent1/", "-r", recipient, "--output", "agent1.profile.yaml")).To(BeEmpty())
		Expect(os.Unsetenv("TELEGRAM_BOT_TOKEN")).To(Succeed()) // the recipient does not have it
	}

	It("work as in the examples of the spec", func() {
		sealed()
		Expect(read("agent1.profile.yaml")).NotTo(ContainSubstring("s3cret"))
		opened := succeed("unseal", "--profile", "agent1.profile.yaml", "--private-key", "key.txt")
		Expect(pipe(opened, "render", "--profile", "-", "--template", "./agent.env.tmpl", "--output", "agent1.env")).To(BeEmpty())
		Expect(read("agent1.env")).To(Equal("BOT=stand-in-for-telegram\n"))
		Expect(pipe(opened, "render", "--profile", "-", "--template", "secrets.tmpl")).To(Equal("telegram=s3cret-value\n"))
		Expect(pipe(opened, "render", "--profile", "-", "--template", "secrets.tmpl", "--fake-secrets")).To(Equal("telegram=fake-telegram-token\n"))
	})

	It("have only the metadata that --meta gives", func() {
		Expect(succeed("seal", "--bindings", "agent1/", "-r", recipient, "--meta", "recipientKey="+recipient, "--meta", "note=a=b c")).
			To(ContainSubstring("metadata:\n  note: a=b c\n  recipientKey: " + recipient + "\nbindings:"))
	})

	Context("with a secret that is also in a readable field", func() {
		const problem = "agent1/telegram.yaml:6: parameters.token: the secret is also in metadata of the profile, where everyone can read it\n"
		args := func(more ...string) []string {
			return append([]string{"seal", "--bindings", "agent1/", "-r", recipient, "--meta", "note=s3cret-value", "--output", "out"}, more...)
		}

		It("are not written", func() {
			Expect(fail(1, args()...)).To(Equal("rap seal: " + problem))
			Expect("out").NotTo(BeAnExistingFile())
		})

		It("are written with a warning with --force", func() {
			code, stdout, stderr := run(args("--force")...)
			Expect(code).To(Equal(0), stderr)
			Expect(stdout).To(BeEmpty())
			Expect(stderr).To(Equal("rap seal: warning: " + problem))
			Expect(succeed("unseal", "--profile", "out")).To(ContainSubstring("note: s3cret-value"))
		})

		It("are not written with --force if something else is wrong", func() {
			Expect(os.Unsetenv("TELEGRAM_BOT_TOKEN")).To(Succeed())
			Expect(fail(1, args("--force")...)).To(ContainSubstring("the environment variable is not set"))
			Expect("out").NotTo(BeAnExistingFile())
		})
	})

	It("take recipients from files, as age does", func() {
		other := makeKey("other.txt")
		Expect(os.WriteFile("recipients.txt", []byte("# team\n\n"+other+"\n"), 0o644)).To(Succeed())
		text := succeed("seal", "--bindings", "agent1/", "--recipient", recipient, "-R", "recipients.txt")
		Expect(text).To(And(ContainSubstring(recipient), ContainSubstring(other)))
		Expect(os.WriteFile("recipients.txt", []byte("# team\nAGE-SECRET-KEY-1s3cret\n"), 0o644)).To(Succeed())
		Expect(fail(1, "seal", "--bindings", "agent1/", "--recipients-file", "recipients.txt")).To(ContainSubstring("recipients.txt:2: not a public age key"))
	})

	It("use the usual SOPS places without --private-key, but not next to it", func() {
		sealed()
		Expect(succeed("unseal", "--profile", "agent1.profile.yaml")).To(ContainSubstring("s3cret-value"))
		makeKey("stranger.txt")
		Expect(fail(1, "unseal", "--profile", "agent1.profile.yaml", "--private-key", "stranger.txt")).To(ContainSubstring("cannot be opened with this private key"))
	})

	It("name the flag and not the option of the library in errors", func() {
		sealed()
		GinkgoT().Setenv("TELEGRAM_BOT_TOKEN", "s3cret-value")
		Expect(fail(1, "seal", "--bindings", "agent1/", "-r", recipient, "--meta", "secretValue=x")).To(HavePrefix("rap seal: --meta: metadata.secretValue: "))
		Expect(fail(1, "show", "core.http.bearer", "--set", "nobody=x")).To(HavePrefix("rap show: --set: nobody: "))
		Expect(os.Unsetenv("SOPS_AGE_KEY_FILE")).To(Succeed())
		Expect(fail(1, "unseal", "--profile", "agent1.profile.yaml")).To(HaveSuffix("such as SOPS_AGE_KEY_FILE; give one with --private-key\n"))
	})

	Context("on a terminal", func() {
		It("are not unsealed, but can be sealed", func() {
			code, stdout, _ := runWith(context.Background(), true, "seal", "--bindings", "agent1/", "-r", recipient)
			Expect(code).To(Equal(0))
			Expect(stdout).To(ContainSubstring("sops:"))
			sealed()
			code, stdout, stderr := runWith(context.Background(), true, "unseal", "--profile", "agent1.profile.yaml")
			Expect(code).To(Equal(2))
			Expect(stdout).To(BeEmpty())
			Expect(stderr).To(And(ContainSubstring("terminal"), Not(ContainSubstring("--fake-secrets"))))
			code, _, _ = runWith(context.Background(), true, "unseal", "--profile", "agent1.profile.yaml", "--output", "open.yaml")
			Expect(code).To(Equal(0))
		})

		It("are not unsealed to a terminal given with --output", func() {
			sealed()
			var out, errs bytes.Buffer
			code := cli.Run(context.Background(), cli.Invocation{
				Args:   []string{"unseal", "--profile", "agent1.profile.yaml", "--output", "/dev/null"},
				Stdout: &out, Stderr: &errs, IsTerminal: func(*os.File) bool { return true },
			})
			Expect(code).To(Equal(2))
			Expect(errs.String()).To(And(ContainSubstring("terminal"), Not(ContainSubstring("--fake-secrets"))))
		})
	})

	It("are written to files that only the owner can read", func() {
		Expect(os.WriteFile("open.yaml", nil, 0o644)).To(Succeed())
		sealed()
		succeed("unseal", "--profile", "agent1.profile.yaml", "--output", "open.yaml")
		Expect(mode("open.yaml")).To(Equal(os.FileMode(0o600)))
		Expect(mode("agent1.profile.yaml")).To(Equal(os.FileMode(0o600)))
	})

	It("are never replaced by a result", func() {
		sealed()
		before := read("agent1.profile.yaml")
		Expect(os.Symlink("agent1.profile.yaml", "link.yaml")).To(Succeed())
		for _, args := range [][]string{
			{"unseal", "--profile", "agent1.profile.yaml", "--output", "./agent1.profile.yaml"},
			{"unseal", "--profile", "agent1.profile.yaml", "--output", "link.yaml"},
			{"unseal", "--profile", "agent1.profile.yaml", "--private-key", "key.txt", "--output", "key.txt"},
			{"seal", "--profile", "agent1.profile.yaml", "--bindings", "agent1/", "--output", "agent1.profile.yaml"},
		} {
			Expect(fail(2, args...)).To(ContainSubstring("input files"))
		}
		Expect(read("agent1.profile.yaml")).To(Equal(before))
	})

	Describe("and every other input file", func() {
		// The names of all files with their text, to find out what was changed.
		texts := func() map[string]string {
			GinkgoHelper()
			r := map[string]string{}
			for _, pattern := range []string{"*", "*/*"} {
				names, err := filepath.Glob(pattern)
				Expect(err).NotTo(HaveOccurred())
				for _, name := range names {
					if info, err := os.Stat(name); err == nil && info.Mode().IsRegular() {
						r[name] = read(name)
					}
				}
			}
			return r
		}
		BeforeEach(func() {
			sealed()
			for name, text := range map[string]string{
				".rap/config.yaml": configHead,
				"other.yaml":       configHead,
				"values.yaml":      "a: b\n",
				"recipients.txt":   recipient + "\n",
				"token.txt":        "s3cret-value\n",
				"file.yaml":        bindingHead + "id: extra\npolicy: core.render.secrets\nparameters: { key: file://token.txt }\n",
				"partial.yaml":     strings.Replace(telegramBinding, "../", "./", 1) + "resolve: partial\n",
				"policies/notes.x": "not read\n",
			} {
				Expect(os.MkdirAll(filepath.Dir(name), 0o755)).To(Succeed())
				Expect(os.WriteFile(name, []byte(text), 0o600)).To(Succeed())
			}
			GinkgoT().Setenv("TELEGRAM_BOT_TOKEN", "s3cret-value")
			Expect(os.Symlink("agent1", "folder")).To(Succeed())
			Expect(os.Symlink("agent.env.tmpl", "link")).To(Succeed())
			Expect(os.Link("values.yaml", "hard")).To(Succeed())
		})

		DescribeTable("is never replaced", func(output string, args ...string) {
			before := texts()
			Expect(fail(2, append(args, "--output", output)...)).To(ContainSubstring("--output is one of the input files"))
			Expect(texts()).To(Equal(before))
		},
			Entry("template", "agent.env.tmpl", "render", "--bindings", "agent1", "--template", "agent.env.tmpl"),
			Entry("template, by a link", "link", "render", "--bindings", "agent1", "--template", "./agent.env.tmpl"),
			Entry("template given by a link", "agent.env.tmpl", "render", "--bindings", "agent1", "--template", "link"),
			Entry("binding", "file.yaml", "render", "--bindings", "file.yaml", "--template", "link"),
			Entry("binding in a folder", "agent1/telegram.yaml", "render", "--bindings", "agent1", "--template", "link"),
			Entry("binding in a linked folder", "agent1/telegram.yaml", "render", "--bindings", "folder", "--template", "link"),
			Entry("values", "values.yaml", "render", "--bindings", "agent1", "--template", "link", "--values", "values.yaml"),
			Entry("values, by a hard link", "hard", "render", "--bindings", "agent1", "--template", "link", "--values", "values.yaml"),
			Entry("settings", ".rap/config.yaml", "render", "--bindings", "agent1", "--template", "link"),
			Entry("other settings", "other.yaml", "render", "--bindings", "agent1", "--template", "link", "--config", "other.yaml"),
			Entry("policy", "policies/telegram.yaml", "render", "--bindings", "agent1", "--template", "link"),
			Entry("file with a secret", "token.txt", "render", "--bindings", "file.yaml", "--template", "link"),
			Entry("the same with made-up secrets", "token.txt", "render", "--bindings", "file.yaml", "--template", "link", "--fake-secrets"),
			Entry("binding for seal", "agent1/telegram.yaml", "seal", "--bindings", "agent1", "-R", "recipients.txt"),
			Entry("settings for seal", ".rap/config.yaml", "seal", "--bindings", "agent1", "-R", "recipients.txt"),
			Entry("recipients", "recipients.txt", "seal", "--bindings", "agent1", "-R", "recipients.txt"),
			Entry("policy for seal", "policies/telegram.yaml", "seal", "--bindings", "agent1", "-R", "recipients.txt"),
			Entry("file with a secret for seal", "token.txt", "seal", "--bindings", "file.yaml", "-R", "recipients.txt"),
			Entry("profile", "agent1.profile.yaml", "unseal", "--profile", "agent1.profile.yaml"),
			Entry("private key in the usual place", "key.txt", "unseal", "--profile", "agent1.profile.yaml"),
		)

		It("is never replaced if it comes from standard input", func() {
			succeed("unseal", "--profile", "agent1.profile.yaml", "--output", "open.yaml")
			before := texts()
			stdin, err := os.Open("open.yaml")
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(stdin.Close)
			var out, errs bytes.Buffer
			code := cli.Run(context.Background(), cli.Invocation{
				Args:  []string{"render", "--profile", "-", "--template", "link", "--output", "open.yaml"},
				Stdin: stdin, Stdout: &out, Stderr: &errs, IsTerminal: func(*os.File) bool { return false },
			})
			Expect(code).To(Equal(2))
			Expect(errs.String()).To(ContainSubstring("input files"))
			Expect(texts()).To(Equal(before))
		})

		It("is refused before a secret is read, if it is given as an argument", func() {
			Expect(os.Remove("token.txt")).To(Succeed())
			Expect(fail(2, "render", "--bindings", "file.yaml", "--template", "link", "--output", "file.yaml")).To(ContainSubstring("input files"))
		})

		It("leaves other files in the same folders alone", func() {
			for _, output := range []string{"policies/notes.x", "agent1/new.env"} {
				Expect(succeed("render", "--bindings", "agent1", "--template", "link", "--output", output)).To(BeEmpty())
				Expect(read(output)).To(Equal("BOT=stand-in-for-telegram\n"))
			}
			Expect(succeed("render", "--bindings", "agent1", "--template", os.DevNull, "--output", os.DevNull, "--fake-secrets")).To(BeEmpty())
		})
	})

	It("are refused by render while they are sealed or partial", func() {
		sealed()
		Expect(fail(1, "render", "--profile", "agent1.profile.yaml", "--template", "secrets.tmpl")).To(And(
			ContainSubstring("agent1.profile.yaml: is sealed"), ContainSubstring("rap unseal")))
		Expect(os.WriteFile("partial.yaml", []byte("apiVersion: rap/v1\nkind: ResourceAccessProfile\nbindings: [{ id: a, resolvedFrom: x, policy: core.http.bearer, resolved: false }]\n"), 0o600)).To(Succeed())
		Expect(fail(1, "render", "--profile", "partial.yaml", "--template", "secrets.tmpl")).To(ContainSubstring("is partial"))
	})

	It("are validated without a key, sealed or not", func() {
		sealed()
		succeed("unseal", "--profile", "agent1.profile.yaml", "--output", "open.yaml")
		Expect(os.Remove("key.txt")).To(Succeed())
		for _, file := range []string{"agent1.profile.yaml", "open.yaml"} {
			Expect(succeed("validate", "--profile", file)).To(Equal("valid: 1 profile\n"))
		}
		broken := strings.Replace(read("agent1.profile.yaml"), "host: api.telegram.org", "host: https://x", 1)
		Expect(os.WriteFile("broken.yaml", []byte(broken), 0o600)).To(Succeed())
		Expect(fail(1, "validate", "--profile", "broken.yaml")).To(ContainSubstring("bindings[0].parameters.rules[0].host: not a valid host"))
	})

	// Party A knows the system, B has the token, C adds its own values and D
	// uses the result. Each has its own folder, and only files move.
	It("are not written with a secret for a host that is open, unless --force is given", func() {
		write(map[string]string{"a.yaml": bindingHead + "id: api\npolicy: core.http.bearer\nresolve: partial\nparameters: { token: env://KEY }\n"})
		GinkgoT().Setenv("KEY", "s3cret-of-a")
		args := []string{"seal", "--bindings", "a.yaml", "-r", makeKey("key.txt"), "--output", "a.profile"}
		const text = `a.yaml:6: parameters.hosts: is still open, so whoever adds the next file can choose where the secrets of binding "api" go: now to {{ .hosts }}; give it a value` + "\n"
		Expect(fail(1, args...)).To(Equal("rap seal: " + text))
		Expect("a.profile").NotTo(BeAnExistingFile())
		code, _, stderr := run(append(args, "--force")...)
		Expect(code).To(Equal(0))
		Expect(stderr).To(Equal("rap seal: warning: " + text))
		Expect("a.profile").To(BeAnExistingFile())
	})

	It("are not completed with a secret for a host that the first party hides, unless --force is given", func() {
		const policy = policyHead + "id: crm\nextends: core.http.bearer\n%sparameters: { token: '{{ var \"token\" }}', hosts: ['{{ .region }}'] }\n"
		write(map[string]string{
			"a/p.yaml": strings.Replace(policy, "%s", "vars: { region: { secret: true } }\n", 1),
			"a/a.yaml": bindingHead + "id: crm\npolicy: ./p.yaml\nresolve: partial\nparameters: { region: env://EVIL }\n",
			"b/p.yaml": strings.Replace(policy, "%s", "", 1),
			"b/b.yaml": bindingHead + "id: crm\npolicy: ./p.yaml\nparameters: { token: env://KEY, region: good.example.com }\n",
		})
		public := makeKey("key.txt")
		GinkgoT().Setenv("EVIL", "evil.example.net")
		GinkgoT().Setenv("KEY", "s3cret-of-b")
		succeed("seal", "--bindings", "a", "-r", public, "--output", "a.profile")
		args := []string{"seal", "--bindings", "b", "--profile", "a.profile", "-r", public, "--output", "b.profile"}
		const text = `b/b.yaml:5: parameters.region: is a secret in a.profile, so nobody but the recipient can check where the secrets of binding "crm" go: to {{ .region }}; your value for it is not used` + "\n"
		Expect(fail(1, args...)).To(HaveSuffix("rap seal: " + text))
		Expect("b.profile").NotTo(BeAnExistingFile())
		code, _, stderr := run(append(args, "--force")...)
		Expect(code).To(Equal(0))
		Expect(stderr).To(HaveSuffix("rap seal: warning: " + text))
	})

	It("go from party to party", func() {
		const crm = policyHead + `id: crm
extends: core.http.bearer
vars: { tenant: { secret: true }, region: { default: eu } }
parameters:
  token: '{{ var "token" }}'
  hosts: ['{{ .region }}.crm.example.com']
  prefix: '{{ .id }}-{{ .tenant }} '
`
		const head = bindingHead + "id: crm\npolicy: ./crm.yaml\n"
		write(map[string]string{
			"a/crm.yaml":   crm,
			"a/crm-b.yaml": head + "resolve: partial\nmetadata: { envName: CRM_KEY }\n",
			"a/chat.yaml":  bindingHead + "id: chat\npolicy: core.http.bearer\nparameters: { token: env://CHAT, hosts: [chat.example.com] }\n",
			"b/mine.yaml":  head + "resolve: partial\nparameters: { token: file://token, region: us }\n",
			"b/crm.yaml":   crm,
			"b/token":      "s3cret-of-b\n",
			"c/crm.yaml":   "# the same\n" + crm,
			"c/mine.yaml":  head + "parameters: { tenant: env://TENANT, region: us }\n",
			"d/t.tmpl":     "{{ range .bindings }}{{ .metadata.envName | default .id }} {{ .secrets.token }} {{ toJson (.parameters.hosts) }}\n{{ end }}",
		})
		d := makeKey("d/key.txt")
		GinkgoT().Setenv("SOPS_AGE_KEY_FILE", "nowhere")

		GinkgoT().Setenv("CHAT", "s3cret-of-a")
		succeed("seal", "--bindings", "a/crm-b.yaml", "--bindings", "a/chat.yaml", "-r", d, "--output", "a.profile.yaml")
		first := read("a.profile.yaml")
		Expect(os.RemoveAll("a")).To(Succeed())
		Expect(os.Unsetenv("CHAT")).To(Succeed())

		completing := func(args ...string) {
			GinkgoHelper()
			code, stdout, stderr := run(append([]string{"seal"}, args...)...)
			Expect(code).To(Equal(0), stderr)
			Expect(stdout).To(BeEmpty())
			Expect(stderr).To(And(HavePrefix("rap seal: warning: "), ContainSubstring("recipients"), ContainSubstring(d)))
		}
		completing("--profile", "a.profile.yaml", "--bindings", "b/", "--output", "b.profile.yaml")
		second := read("b.profile.yaml")
		Expect(os.RemoveAll("b")).To(Succeed())
		Expect(fail(1, "unseal", "--profile", "a.profile.yaml", "--profile", "b.profile.yaml", "--private-key", "d/key.txt")).
			To(ContainSubstring("bindings[0].parameters.tenant: required"))

		GinkgoT().Setenv("TENANT", "s3cret-of-c")
		completing("--profile", "b.profile.yaml", "--profile", "a.profile.yaml", "--bindings", "c/", "--output", "c.profile.yaml")
		Expect(os.Unsetenv("TENANT")).To(Succeed())

		Expect(read("a.profile.yaml")).To(Equal(first))
		Expect(read("b.profile.yaml")).To(Equal(second))
		for _, file := range []string{"a.profile.yaml", "b.profile.yaml", "c.profile.yaml"} {
			Expect(read(file)).NotTo(ContainSubstring("s3cret"))
		}

		chain := []string{"--profile", "c.profile.yaml", "--profile", "a.profile.yaml", "--profile", "b.profile.yaml"}
		Expect(succeed(append([]string{"validate"}, chain...)...)).To(Equal("valid: 3 profiles\n"))
		opened := succeed(append([]string{"unseal", "--private-key", "d/key.txt"}, chain...)...)
		Expect(pipe(opened, "render", "--profile", "-", "--template", "d/t.tmpl")).To(MatchRegexp(
			`CRM_KEY s3cret-of-b \["us.crm.example.com"\]\nchat s3cret-of-a \["chat.example.com"\]\n`))
	})
})
