package cli_test

import (
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/gittest"
)

var _ = Describe("show --id", func() {
	const (
		infra  = "github.com/acme/infra"
		crm    = infra + "//access/crm.yaml@v1.2.0"
		stdBot = "github.com/0xcfff/rap//policies/telegram-bot.yaml@policies/v1.0.0"
	)
	var (
		server *gittest.Server
		remote *gittest.Repository
	)
	crmPolicy := policyHead + `id: crm.api
title: CRM
extends: core.http.bearer
vars: { team: { default: sales } }
parameters:
  token: '{{ var "token" }}'
  hosts: ["{{ .team }}.example.com"]
`
	settings := func(text string) {
		GinkgoHelper()
		Expect(os.WriteFile(".rap/config.yaml", []byte(configHead+text), 0o644)).To(Succeed())
	}
	BeforeEach(func() {
		server = gittest.NewServer()
		server.Setenv()
		std := server.Repository("github.com/0xcfff/rap")
		std.CommitTree(filepath.Join("..", ".."))
		std.Git("tag", "policies/v1.0.0")
		remote = server.Repository(infra)
		remote.Commit(map[string]string{"access/crm.yaml": crmPolicy})
		remote.Git("tag", "v1.2.0")
		write(map[string]string{
			".rap/config.yaml": configHead + "sources: { acme: { address: " + infra + "//access, version: v1.2.0 } }\n",
			"local/own.yaml":   strings.Replace(crmPolicy, "crm.api", "own.api", 1),
			"copy/crm.yaml":    crmPolicy,
		})
	})

	It("prints the same as for the reference that it finds, which is in the line of the chain", func() {
		for _, id := range []string{"crm.api", "crm.api@v1.2.0"} {
			shown := succeed("show", "--id", id)
			Expect(shown).To(HavePrefix("CRM  [crm.api]\n" + crm + " -> core.http.bearer\n\n" + legend))
			Expect(shown).To(Equal(succeed("show", crm)))
		}
		Expect(succeed("show", "--id", "core.http.bearer")).To(Equal(succeed("show", "core.http.bearer")))
	})

	It("fills variables with --set", func() {
		args := []string{"--set", "team=support", "--set", "token=s3cret"}
		shown := succeed(append([]string{"show", "--id", "crm.api"}, args...)...)
		Expect(shown).To(And(ContainSubstring("https://support.example.com/*"), Not(ContainSubstring("s3cret"))))
		Expect(shown).To(Equal(succeed(append([]string{"show", crm}, args...)...)))
		Expect(fail(1, "show", "--id", "crm.api", "--set", "nobody=x")).To(ContainSubstring("--set: "))
	})

	It("uses the cache folder that is given, and offline only that", func() {
		missing := fail(1, "show", "--id", "crm.api", "--offline", "--cache-dir", "cache")
		Expect(missing).To(ContainSubstring("\nsource acme: " + infra + "@v1.2.0 is not in the cache, and nothing is downloaded offline; fetch it first\n"))
		Expect("cache").NotTo(BeADirectory())
		online := succeed("show", "--id", "crm.api", "--cache-dir", "cache")
		Expect(filepath.Join("cache", "repositories")).To(BeADirectory())
		Expect(os.RemoveAll(server.Root)).To(Succeed())
		Expect(succeed("show", "--id", "crm.api", "--offline", "--cache-dir", "cache")).To(Equal(online))
	})

	It("searches the lookup paths of the settings and prints warnings of the search to stderr", func() {
		settings("lookupPaths: [../local]\nsources: { acme: { address: " + infra + "//access, version: v1.2.0 } }\n")
		code, stdout, stderr := run("show", "--id", "own.api")
		Expect(code).To(Equal(0))
		Expect(stdout).To(HavePrefix("CRM  [own.api]\n./local/own.yaml -> core.http.bearer\n"))
		Expect(stderr).To(Equal("rap show: warning: own.api was found in ./local/own.yaml, but it is not known whether there is another one: source acme: " + infra + "@v1.2.0 is not in the cache\n"))
	})

	It("fails for an ID that is missing, in several places or none at all", func() {
		Expect(fail(1, "show", "--id", "nobody")).To(HavePrefix("rap show: no policy with the ID nobody in acme@v1.2.0; "))
		succeed("fetch", crm)
		settings("lookupPaths: [../copy]\nsources: { acme: { address: " + infra + "//access, version: v1.2.0 } }\n")
		Expect(fail(1, "show", "--id", "crm.api")).To(ContainSubstring("more than one place: ./copy/crm.yaml, " + crm))
		wrong := fail(1, "show", "--id", "./s3cret.yaml")
		Expect(wrong).To(And(ContainSubstring("not the ID of a policy"), Not(ContainSubstring("Describe"))))
	})

	It("finds a std policy at the default version of the settings, and only then without a version", func() {
		Expect(fail(1, "show", "--id", "std.telegram.bot")).To(ContainSubstring("no default version: std; "))
		settings("sources: { std: { version: v1.0.0 } }\n")
		Expect(succeed("show", "--id", "std.telegram.bot")).To(HavePrefix("Telegram bot  [std.telegram.bot]\n" + stdBot + " -> core.http.token\n"))
		Expect(fail(1, "show", "std.telegram.bot")).To(ContainSubstring("needs a version"))
	})

	DescribeTable("is wrong usage", func(message string, args ...string) {
		Expect(fail(2, append([]string{"show"}, args...)...)).To(ContainSubstring(message))
	},
		Entry("with a reference", "takes only one of a policy reference, --id and --bindings", "./a.yaml", "--id", "crm.api"),
		Entry("with bindings", "takes only one of a policy reference, --id and --bindings", "--id", "crm.api", "--bindings", "b"),
		Entry("with an empty ID, as from an unset shell variable", "must not be empty", "--id", ""),
	)
})
