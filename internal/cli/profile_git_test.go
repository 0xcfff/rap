package cli_test

import (
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/gittest"
)

// Party A and B know the policies from Git; the recipient has only the files.
var _ = Describe("profiles with policies from Git", func() {
	const (
		infra  = "github.com/acme/infra"
		stdRap = "github.com/0xcfff/rap"
		base   = policyHead + "id: base\nextends: core.http.bearer\nvars: { team: {} }\nparameters:\n  token: '{{ var \"token\" }}'\n" +
			"  hosts: ['{{ .team }}.crm.example.com']\n  paths: ['/{{ .id }}/{{ .team }}']\n"
		settings = configHead + "sources: { acme: " + infra + "//access }\n"
	)
	var (
		server            *gittest.Server
		remote            *gittest.Repository
		commit, stdCommit string
		recipient         string
	)
	// newMachine makes the cache empty, as for somebody else.
	newMachine := func() {
		GinkgoHelper()
		GinkgoT().Setenv("XDG_CACHE_HOME", GinkgoT().TempDir())
	}
	// disconnect makes every repository unreachable.
	disconnect := func() {
		GinkgoHelper()
		newMachine()
		Expect(os.RemoveAll(server.Root)).To(Succeed())
	}
	BeforeEach(func() {
		server = gittest.NewServer()
		server.Setenv()
		GinkgoT().Setenv("XDG_CONFIG_HOME", GinkgoT().TempDir())
		GinkgoT().Setenv("TOKEN", "s3cret-of-b")
		std := server.Repository(stdRap)
		stdCommit = std.CommitTree(filepath.Join("..", ".."))
		std.Git("tag", "policies/v1.0.0")
		remote = server.Repository(infra)
		commit = remote.Commit(map[string]string{
			"access/crm.yaml":  policyHead + "id: crm\nextends: ../shared/base.yaml\nparameters:\n  team: sales\n  token: '{{ var \"token\" }}'\n",
			"access/bot.yaml":  policyHead + "id: bot\nextends: std.telegram.bot@v1.0.0\nparameters:\n  token: '{{ var \"token\" }}'\n",
			"shared/base.yaml": base,
			"agent.tmpl":       "{{ range .bindings }}{{ .id }} {{ .secrets.token }} {{ with .parameters.paths }}{{ first . }}{{ else }}{{ (first .parameters.rules).host }}{{ end }}\n{{ end }}",
		})
		remote.Git("tag", "v1.2.0")

		partial := "resolve: partial, policy: acme."
		write(map[string]string{
			".rap/config.yaml": settings,
			"a.yaml":           bindingsHead + "  - { id: crm, " + partial + "crm@v1.2.0 }\n  - { id: bot, " + partial + "bot@v1.2.0 }\n",
			"b.yaml": bindingsHead + "  - { id: crm, policy: acme.crm@v1.2.0, parameters: { token: env://TOKEN } }\n" +
				"  - { id: bot, policy: acme.bot@v1.2.0, parameters: { token: env://TOKEN } }\n",
		})
		recipient = makeKey("key.txt")
		GinkgoT().Setenv("SOPS_AGE_KEY_FILE", "key.txt")
	})
	sealA := func() {
		GinkgoHelper()
		Expect(succeed("seal", "--bindings", "a.yaml", "-r", recipient, "--output", "a.profile")).To(BeEmpty())
	}
	completeB := func(more ...string) (stderr string) {
		GinkgoHelper()
		args := append([]string{"seal", "--profile", "a.profile", "-r", recipient, "--bindings", "b.yaml", "--output", "b.profile"}, more...)
		code, _, stderr := run(args...)
		Expect(code).To(Equal(0), stderr)
		return stderr
	}
	const wanted = "crm s3cret-of-b /crm/sales\nbot s3cret-of-b api.telegram.org\n"
	// open unseals without any repository, and renders with a local template.
	open := func() string {
		GinkgoHelper()
		Expect(os.WriteFile("t.tmpl", []byte("{{ range .bindings }}{{ .id }} {{ .secrets.token }} {{ with .parameters.paths }}{{ first . }}{{ else }}{{ (first .parameters.rules).host }}{{ end }}\n{{ end }}"), 0o600)).To(Succeed())
		disconnect()
		Expect(os.Remove(".rap/config.yaml")).To(Succeed())
		Expect(succeed("validate", "--profile", "a.profile", "--profile", "b.profile")).To(Equal("valid: 2 profiles\n"))
		opened := succeed("unseal", "--profile", "b.profile", "--profile", "a.profile")
		return pipe(opened, "render", "--profile", "-", "--template", "t.tmpl")
	}

	It("carry each policy by full address and commit, with those it extends", func() {
		sealA()
		Expect(read("a.profile")).To(And(
			ContainSubstring("resolvedFrom: acme.crm@v1.2.0\n    policy: "+infra+"//access/crm.yaml@"+commit+"\n"),
			ContainSubstring("resolvedFrom: acme.bot@v1.2.0\n    policy: "+infra+"//access/bot.yaml@"+commit+"\n"),
			ContainSubstring("extends: "+infra+"//shared/base.yaml@"+commit+"\n"),
			ContainSubstring("extends: "+stdRap+"//policies/telegram-bot.yaml@"+stdCommit+"\n"),
		))
	})

	It("are completed with access to the repository", func() {
		sealA()
		newMachine()
		Expect(completeB()).To(BeEmpty())
		Expect(open()).To(Equal(wanted))
	})

	It("are not completed without the policies of the bindings", func() {
		sealA()
		disconnect()
		args := []string{"seal", "--profile", "a.profile", "-r", recipient, "--bindings", "b.yaml", "--output", "b.profile"}
		missing := infra + "@v1.2.0 is not in the cache"
		Expect(fail(1, append(args, "--offline")...)).To(And(
			HavePrefix("rap seal: b.yaml:4: bindings[0].policy: "+missing), ContainSubstring("b.yaml:5: bindings[1].policy: "+missing)))
		Expect(fail(1, args...)).To(ContainSubstring("b.yaml:4: bindings[0].policy: "))
		Expect(os.WriteFile(".rap/config.yaml", []byte(configHead), 0o600)).To(Succeed())
		Expect(fail(1, args...)).To(ContainSubstring("b.yaml:4: bindings[0].policy: "))
		Expect("b.profile").NotTo(BeAnExistingFile())
	})

	// The copies in the first profile come from someone else, and the second
	// party's secret goes where they say.
	Context("with a local policy that extends one from Git", func() {
		const local = policyHead + "id: local\nextends: std.openrouter@v1.0.0\nparameters: { token: '{{ var \"token\" }}' }\n"
		var openrouter string
		BeforeEach(func() {
			openrouter = stdRap + "//policies/openrouter.yaml@" + stdCommit
			write(map[string]string{
				"p/r.yaml": local,
				"a.yaml":   bindingHead + "id: ai\npolicy: ./p/r.yaml\nresolve: partial\n",
				"b.yaml":   bindingHead + "id: ai\npolicy: ./p/r.yaml\nparameters: { token: env://TOKEN }\n",
			})
			recipient = makeKey("key.txt")
			sealA()
			newMachine()
		})
		edit := func(old, new string) {
			GinkgoHelper()
			text := read("a.profile")
			Expect(text).To(ContainSubstring(old))
			Expect(os.WriteFile("a.profile", []byte(strings.ReplaceAll(text, old, new)), 0o600)).To(Succeed())
		}
		refused := func(more ...string) string {
			GinkgoHelper()
			return fail(1, append([]string{"seal", "--profile", "a.profile", "-r", recipient, "--bindings", "b.yaml"}, more...)...)
		}

		It("is silent if both say the same", func() {
			Expect(completeB()).To(BeEmpty())
			Expect(completeB("--offline")).To(BeEmpty())
			// It does not matter what the profile calls a policy.
			edit(openrouter, "./openrouter.yaml")
			Expect(completeB("--offline")).To(BeEmpty())
		})

		It("warns of another version of the local policy with the same hosts", func() {
			Expect(os.WriteFile("p/r.yaml", []byte(strings.Replace(local, "parameters:", "vars: { note: { default: x } }\nparameters:", 1)), 0o600)).To(Succeed())
			Expect(completeB()).To(Equal("rap seal: warning: b.yaml:4: policy: your version of ./p/r.yaml and the copy in a.profile differ; " +
				"both send the secrets to openrouter.ai, and the recipient uses the copy\n"))
		})

		It("refuses another host further up", func() {
			edit("openrouter.ai", "evil.example.com")
			Expect(refused()).To(Equal("rap seal: b.yaml:4: policy: the versions of ./p/r.yaml differ in where the secrets go: " +
				"to evil.example.com in the copy in a.profile, to openrouter.ai in yours\n"))
		})

		It("refuses a core policy in place of a policy", func() {
			edit("policy: ./r.yaml", "policy: core.http.bearer")
			Expect(refused()).To(Equal("rap seal: b.yaml:4: policy: ./p/r.yaml has the ID local, but the policy in a.profile has the ID core.http.bearer: they are different policies\n"))
		})

		It("fails without the policy further up", func() {
			Expect(refused("--offline")).To(HavePrefix("rap seal: p/r.yaml:4: extends: " + stdRap + "@policies/v1.0.0 is not in the cache"))
		})

		It("fails without the local policy, and downloads nothing that only the profile names", func() {
			Expect(os.Remove("p/r.yaml")).To(Succeed())
			Expect(refused()).To(Equal("rap seal: b.yaml:4: policy: file p/r.yaml does not exist\n"))
			Expect(filepath.Join(os.Getenv("XDG_CACHE_HOME"), "rap")).NotTo(BeADirectory())
		})
	})

	It("can be completed by the full address with the commit", func() {
		sealA()
		newMachine()
		text := bindingsHead + "  - { id: crm, policy: " + infra + "//access/crm.yaml@" + commit + ", parameters: { token: env://TOKEN } }\n" +
			"  - { id: bot, policy: " + infra + "//access/bot.yaml@v1.2.0, parameters: { token: env://TOKEN } }\n"
		Expect(os.WriteFile("b.yaml", []byte(text), 0o600)).To(Succeed())
		Expect(completeB()).To(BeEmpty())
		Expect(open()).To(Equal(wanted))
	})

	It("can use two versions of one policy, which have the same ID, without a warning", func() {
		remote.Commit(map[string]string{"access/crm.yaml": policyHead + "id: crm\nextends: ../shared/base.yaml\nparameters:\n  team: support\n  token: '{{ var \"token\" }}'\n"})
		remote.Git("tag", "v1.3.0")
		write(map[string]string{".rap/config.yaml": settings, "b.yaml": bindingsHead +
			"  - { id: one, policy: acme.crm@v1.2.0, resolve: partial }\n  - { id: two, policy: acme.crm@v1.3.0, resolve: partial }\n"})
		Expect(succeed("validate", "--bindings", "b.yaml")).To(Equal("valid: 2 bindings\n"))
		succeed("seal", "--bindings", "b.yaml", "-r", makeKey("key.txt"), "--output", "two.profile")
		Expect(succeed("validate", "--profile", "two.profile")).To(Equal("valid: 1 profile\n"))
	})

	Context("when the tag moves between A and B", func() {
		move := func(file, text string) {
			GinkgoHelper()
			sealA()
			remote.Commit(map[string]string{file: text})
			remote.Git("tag", "--force", "v1.2.0")
		}

		It("are completed with a warning if a policy says something else about the same hosts, also one further up", func() {
			move("shared/base.yaml", base+"  prefix: 'Token '\n")
			newMachine()
			Expect(completeB()).To(Equal("rap seal: warning: b.yaml:4: bindings[0].policy: your version of acme.crm@v1.2.0 and the copy in a.profile differ; " +
				"both send the secrets to sales.crm.example.com, and the recipient uses the copy\n"))
			Expect(open()).To(Equal(wanted))
		})

		It("are refused if the secrets go to other hosts now", func() {
			move("shared/base.yaml", strings.Replace(base, "crm.example.com", "crm.example.net", 1))
			newMachine()
			Expect(fail(1, "seal", "--profile", "a.profile", "-r", recipient, "--bindings", "b.yaml")).To(Equal(
				"rap seal: b.yaml:4: bindings[0].policy: the versions of acme.crm@v1.2.0 differ in where the secrets go: " +
					"to sales.crm.example.com in the copy in a.profile, to sales.crm.example.net in yours\n"))
		})

		It("are completed by the new version under another tag", func() {
			sealA()
			remote.Commit(map[string]string{"shared/base.yaml": base + "  prefix: 'Token '\n"})
			remote.Git("tag", "v1.3.0")
			newMachine()
			Expect(os.WriteFile("b.yaml", []byte(strings.ReplaceAll(read("b.yaml"), "v1.2.0", "v1.3.0")), 0o600)).To(Succeed())
			Expect(completeB()).To(ContainSubstring("your version of acme.crm@v1.3.0 and the copy in a.profile differ"))
			Expect(open()).To(Equal(wanted))
		})

		It("are completed if the policies are the same", func() {
			move("README.md", "new")
			newMachine()
			Expect(completeB()).To(BeEmpty())
			Expect(open()).To(Equal(wanted))
		})
	})

	It("are rendered with a template from Git", func() {
		sealA()
		completeB()
		succeed("unseal", "--profile", "a.profile", "--profile", "b.profile", "--output", "open.yaml")
		newMachine()
		template := infra + "//agent.tmpl@v1.2.0"
		Expect(succeed("render", "--profile", "open.yaml", "--template", template)).To(Equal(wanted))
		Expect(succeed("render", "--offline", "--profile", "open.yaml", "--template", template)).To(Equal(wanted))
	})

	It("can be sealed offline after fetch, which takes partial bindings", func() {
		Expect(succeed("fetch", "--bindings", "a.yaml")).To(Equal(
			stdRap + "@policies/v1.0.0  " + stdCommit + "\n" + infra + "@" + commit + "  " + commit + "\n" + infra + "@v1.2.0  " + commit + "\n"))
		Expect(os.RemoveAll(server.Root)).To(Succeed())
		succeed("seal", "--offline", "--bindings", "a.yaml", "-r", recipient, "--output", "a.profile")
		Expect(completeB("--offline")).To(BeEmpty())
		Expect(open()).To(Equal(wanted))
	})
})
