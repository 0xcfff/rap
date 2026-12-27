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
		base   = policyHead + "extends: core.http.bearer\nvars: { team: {} }\nparameters:\n  token: '{{ var \"token\" }}'\n" +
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
			"access/crm.yaml":  policyHead + "extends: ../shared/base.yaml\nparameters:\n  team: sales\n  token: '{{ var \"token\" }}'\n",
			"access/bot.yaml":  policyHead + "extends: std.telegram.bot@v1.0.0\nparameters:\n  token: '{{ var \"token\" }}'\n",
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

	DescribeTable("are completed with --offline and an empty cache, with a warning", func(settings string) {
		sealA()
		disconnect()
		Expect(os.WriteFile(".rap/config.yaml", []byte(settings), 0o600)).To(Succeed())
		Expect(completeB("--offline")).To(And(
			ContainSubstring("bindings[0].policy: the copy of "+infra+"//access/crm.yaml@"+commit+" in a.profile is used, but cannot be compared"),
			ContainSubstring("bindings[0].policy: the copy of "+infra+"//shared/base.yaml@"+commit+" in a.profile is used, but cannot be compared"),
			ContainSubstring("bindings[1].policy: the copy of "+infra+"//access/bot.yaml@"+commit+" in a.profile is used, but cannot be compared"),
			ContainSubstring("bindings[1].policy: the copy of "+stdRap+"//policies/telegram-bot.yaml@"+stdCommit+" in a.profile is used, but cannot be compared")))
		Expect(open()).To(Equal(wanted))
	},
		Entry("with the prefix in the settings", settings),
		Entry("without it", configHead),
	)

	// The copies in the first profile come from someone else, and the second
	// party's secret goes where they say.
	Context("with a local policy that extends one from Git", func() {
		const (
			local   = policyHead + "extends: std.openrouter@v1.0.0\nparameters: { token: '{{ var \"token\" }}' }\n"
			changed = "says something else than the policy itself"
		)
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
			Expect(os.WriteFile("a.profile", []byte(strings.Replace(text, old, new, 1)), 0o600)).To(Succeed())
		}
		write := func(file, text string) {
			GinkgoHelper()
			Expect(os.WriteFile(file, []byte(text), 0o600)).To(Succeed())
		}
		refused := func(more ...string) string {
			GinkgoHelper()
			return fail(1, append([]string{"seal", "--profile", "a.profile", "-r", recipient, "--bindings", "b.yaml"}, more...)...)
		}
		warning := func(copy, reason string) string {
			return "rap seal: warning: b.yaml:4: policy: the copy of " + copy + " in a.profile is used, but cannot be compared with the policy itself: " + reason
		}

		It("warns of the copy further up that was not compared", func() {
			edit("openrouter.ai", "evil.example.com")
			stderr := completeB("--offline")
			Expect(stderr).To(HavePrefix(warning(openrouter, stdRap+"@policies/v1.0.0 is not in the cache")))
			Expect(strings.Count(stderr, "warning")).To(Equal(1), stderr)
		})

		It("refuses a changed copy if the policy is in the cache", func() {
			edit("openrouter.ai", "evil.example.com")
			succeed("fetch", "./p/r.yaml")
			Expect(refused("--offline")).To(ContainSubstring(changed))
		})

		It("compares the local policy also if the one above it cannot be loaded", func() {
			write("p/r.yaml", strings.Replace(local, "parameters: {", "parameters: { header: X-Key,", 1))
			Expect(refused("--offline")).To(ContainSubstring(changed))
		})

		It("says nothing of a local policy that does not exist, but warns of the one above it", func() {
			Expect(os.Remove("p/r.yaml")).To(Succeed())
			stderr := completeB("--offline")
			Expect(stderr).To(HavePrefix(warning(openrouter, "")))
			Expect(strings.Count(stderr, "warning")).To(Equal(1), stderr)
		})

		It("compares what is in the cache also below a policy that does not exist", func() {
			succeed("fetch", "std.openrouter@v1.0.0")
			Expect(os.Remove("p/r.yaml")).To(Succeed())
			Expect(completeB()).To(BeEmpty())
			edit("openrouter.ai", "evil.example.com")
			Expect(refused()).To(ContainSubstring(changed))
		})

		It("never downloads from an address that only the profile names", func() {
			Expect(os.Remove("p/r.yaml")).To(Succeed())
			Expect(completeB()).To(HavePrefix(warning(openrouter, "")))
			Expect(filepath.Join(os.Getenv("XDG_CACHE_HOME"), "rap")).NotTo(BeADirectory())
		})

		DescribeTable("warns, with the reason, if the local policy exists but cannot be used", func(prepare func(), reason string) {
			succeed("fetch", "std.openrouter@v1.0.0")
			prepare()
			Expect(completeB("--offline")).To(Equal(warning("./r.yaml", reason+"\n")))
		},
			Entry("as it is not valid", func() { write("p/r.yaml", "kind: s3cret\n") }, "p/r.yaml:1: apiVersion: is required"),
			Entry("as it is no file", func() {
				Expect(os.Remove("p/r.yaml")).To(Succeed())
				Expect(os.Mkdir("p/r.yaml", 0o700)).To(Succeed())
			}, "cannot read file p/r.yaml: is a directory"),
		)

		It("warns also if the profile calls a policy from Git a local one", func() {
			text := strings.ReplaceAll(read("a.profile"), openrouter, "./openrouter.yaml")
			write("a.profile", text)
			Expect(completeB("--offline")).To(HavePrefix(warning("./openrouter.yaml", stdRap+"@policies/v1.0.0 is not in the cache")))
		})

		It("refuses a core policy in place of a policy, without loading it", func() {
			edit("policy: ./r.yaml", "policy: core.http.bearer")
			Expect(os.Remove("p/r.yaml")).To(Succeed())
			Expect(refused("--offline")).To(ContainSubstring(changed))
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

	Context("when the tag moves between A and B", func() {
		move := func(file, text string) {
			GinkgoHelper()
			sealA()
			remote.Commit(map[string]string{file: text})
			remote.Git("tag", "--force", "v1.2.0")
		}

		It("are refused if a policy says something else now, also one further up", func() {
			move("shared/base.yaml", base+"  prefix: 'Token '\n")
			newMachine()
			Expect(fail(1, "seal", "--profile", "a.profile", "-r", recipient, "--bindings", "b.yaml")).To(Equal(
				"rap seal: b.yaml:4: bindings[0].policy: the copy of this policy in a.profile says something else than the policy itself\n"))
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
