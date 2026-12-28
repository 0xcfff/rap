package cli_test

import (
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/gittest"
)

var _ = Describe("policies and templates from Git", func() {
	const infra = "github.com/acme/infra"
	var (
		server         *gittest.Server
		remote         *gittest.Repository
		commit, stdRap string
	)
	BeforeEach(func() {
		server = gittest.NewServer()
		server.Setenv()
		rap := server.Repository("github.com/0xcfff/rap")
		stdRap = rap.CommitTree(filepath.Join("..", ".."))
		rap.Git("tag", "policies/v1.0.0")
		remote = server.Repository(infra)
		commit = remote.Commit(map[string]string{
			"access/crm.yaml": policyHead + "id: crm\nextends: core.http.bearer\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: [crm.example.com]\n",
			"bad.yaml":        policyHead + "id: bad\nextends: acme.crm@v1.2.0\n",
			"agent.tmpl":      envTemplate,
			"broken.tmpl":     "\n{{ env \"HOME\" }}",
		})
		remote.Git("tag", "v1.2.0")
		write(map[string]string{
			".rap/config.yaml": configHead + "sources:\n  acme: " + infra + "//access\nresolvers:\n  kpx: { command: ../never.sh }\n",
			"never.sh":         "#!/bin/sh\ntouch called\n",
			"b.yaml": bindingsHead +
				"  - { id: telegram, policy: std.telegram.bot@v1.0.0, parameters: { token: kpx://telegram } }\n" +
				"  - { id: crm, policy: acme.crm@v1.2.0, parameters: { token: kpx://crm } }\n",
			"extends.yaml": policyHead + "id: extends\nextends: " + infra + "//bad.yaml@v1.2.0\n",
			"branch.yaml":  policyHead + "id: branch\nextends: " + infra + "//access/crm.yaml@main\n",
		})
	})
	failWith := func(want string, args ...string) {
		GinkgoHelper()
		Expect(fail(1, args...)).To(ContainSubstring(want))
	}

	It("shows a std policy", func() {
		Expect(succeed("show", "std.telegram.bot@v1.0.0")).To(Equal(`Telegram bot  [std.telegram.bot]
std.telegram.bot@v1.0.0 -> core.http.token

` + legend + `  token  [rs]  string

Rules
  1. ANY https://api.telegram.org/bot<token>/*
         https://api.telegram.org/file/bot<token>/*
`))
	})

	It("fetches everything, after which all commands work offline", func() {
		address := infra + "//agent.tmpl@v1.2.0"
		Expect(succeed("fetch", "--bindings", "b.yaml", "--template", address, "std.github.pat@v1.0.0", infra+"//access/crm.yaml@"+commit)).To(Equal(
			"github.com/0xcfff/rap@policies/v1.0.0  " + stdRap + "\n" +
				infra + "@" + commit + "  " + commit + "\n" +
				infra + "@v1.2.0  " + commit + "\n"))

		Expect(os.RemoveAll(server.Root)).To(Succeed())
		Expect(succeed("validate", "--offline", "--bindings", "b.yaml", "std.github.pat@v1.0.0")).To(Equal("valid: 2 bindings, 1 policy\n"))
		Expect(succeed("show", "--offline", "--bindings", "b.yaml")).To(ContainSubstring("\ncrm: crm\n  1. ANY https://crm.example.com/*\n"))
		Expect(succeed("render", "--offline", "--bindings", "b.yaml", "--template", address, "--fake-secrets")).To(Equal(
			"TELEGRAM=stand-in-for-telegram\nCRM=stand-in-for-crm\n"))
		Expect("called").NotTo(BeAnExistingFile(), "a resolver was called")
	})

	It("names what is missing with --offline", func() {
		failWith("b.yaml:5: bindings[1].policy: "+infra+"@v1.2.0 is not in the cache", "validate", "--offline", "--bindings", "b.yaml")
		failWith(infra+"//agent.tmpl@v1.2.0: "+infra+"@v1.2.0 is not in the cache", "render", "--offline", "--fake-secrets",
			"--bindings", writeBinding(), "--template", infra+"//agent.tmpl@v1.2.0")
	})

	It("downloads without fetch and uses the cached tag until the next fetch", func() {
		Expect(succeed("show", "acme.crm@v1.2.0")).To(ContainSubstring("crm.example.com"))
		remote.Commit(map[string]string{"access/crm.yaml": policyHead + "id: crm\nextends: core.http.bearer\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: [new.example.com]\n"})
		remote.Git("tag", "--force", "v1.2.0")
		Expect(succeed("show", "acme.crm@v1.2.0")).To(ContainSubstring("crm.example.com"))
		code, _, stderr := run("fetch", "acme.crm@v1.2.0")
		Expect(code).To(Equal(0))
		Expect(stderr).To(ContainSubstring("warning: the tag v1.2.0 of " + infra + " has moved"))
		Expect(succeed("show", "acme.crm@v1.2.0")).To(ContainSubstring("new.example.com"))
	})

	It("rejects a remote extends with a private prefix, and a branch", func() {
		failWith(infra+"//bad.yaml@"+commit+":4: extends: a policy in a repository cannot use the prefix acme", "validate", "./extends.yaml")
		failWith("branch.yaml:4: extends: main is a branch", "validate", "./branch.yaml")
		failWith("branch.yaml:4: extends: main is a branch", "fetch", "./branch.yaml")
	})

	It("reports problems in a remote template at its address", func() {
		failWith(infra+"//broken.tmpl@"+commit, "render", "--fake-secrets", "--bindings", "b.yaml", "--template", infra+"//broken.tmpl@v1.2.0")
		failWith("needs a version", "render", "--fake-secrets", "--bindings", "b.yaml", "--template", infra+"//agent.tmpl")
	})

	DescribeTable("never prints credentials of an address on the command line", func(args ...string) {
		failWith("<address>: ", args...)
	},
		Entry("show", "show", "https://user:s3cret@github.com/acme/infra//a.yaml@v1"),
		Entry("validate", "validate", "user:s3cret@github.com/acme/infra//a.yaml@v1"),
		Entry("fetch", "fetch", "user:s3cret@github.com/acme/infra//a.yaml@v1"),
		Entry("a template", "fetch", "--template", "https://user:s3cret@github.com/acme/infra//a.tmpl@v1"),
	)

	DescribeTable("never prints a reference that has none of the known forms", func(args ...string) {
		failWith("<reference>: not a known reference", args...)
	},
		Entry("show with credentials", "show", "user:s3cret@github.com/acme/infra"),
		Entry("show with a token as user", "show", "s3cret@github.com/acme/infra"),
		Entry("show with an address that lacks a slash", "show", "user:s3cret@github.com/acme/infra/a.yaml@v1"),
		Entry("show with a word", "show", "s3cret"),
		Entry("show with a secret as version", "show", "std.telegram.bot@s3cret value"),
		Entry("validate", "validate", "user:s3cret@github.com/acme/infra"),
		Entry("fetch", "fetch", "user:s3cret@github.com/acme/infra"),
	)

	It("prints a reference that has a known form but is wrong", func() {
		for ref, reason := range map[string]string{
			"std.telegram.bot": "needs a version",
			"other.crm@v1.0.0": "unknown prefix other: it is not in sources of the settings, looked for in .rap/config.yaml and ",
			"core.nothing":     "unknown core policy",
			"./no.yaml":        "does not exist",
		} {
			failWith(ref+": ", "show", ref)
			failWith(reason, "show", ref)
		}
	})

	It("has nothing to fetch when everything is local", func() {
		Expect(os.WriteFile("x.tmpl", nil, 0o644)).To(Succeed())
		Expect(succeed("fetch", "core.http.bearer", "--template", "./x.tmpl")).To(Equal("nothing to fetch: everything is local\n"))
	})

	It("does not take an address without // for a local template", func() {
		for _, command := range [][]string{{"fetch"}, {"render", "--fake-secrets", "--bindings", writeBinding()}} {
			failWith(infra+"/x.tmpl: no such file or directory", append(command, "--template", infra+"/x.tmpl")...)
			failWith("<template>: no such file or directory", append(command, "--template", "user:s3cret@github.com/acme/infra/x.tmpl")...)
		}
	})

	It("refuses fetch without arguments", func() {
		Expect(fail(2, "fetch")).To(ContainSubstring("nothing to fetch"))
	})

	It("refuses fetch --offline and names the command that checks the cache", func() {
		Expect(fail(2, "fetch", "--offline", "--bindings", "b.yaml")).To(ContainSubstring("rap validate --offline"))
	})

	It("names with validate --offline every version that is not in the cache", func() {
		Expect(os.WriteFile("more.yaml", []byte(bindingsHead+
			"  - { id: old, policy: acme.crm@v1.1.0, parameters: { token: kpx://old } }\n"+
			"  - { id: broken, policy: core.http.bearer }\n"), 0o644)).To(Succeed())
		args := []string{"validate", "--offline", "--bindings", "b.yaml", "--bindings", "more.yaml", "std.github.pat@v0.9.0", infra + "//access/crm.yaml@v1.3.0"}
		lines := strings.Split(fail(1, args...), "\n")
		const reason = " is not in the cache, and nothing is downloaded offline; fetch it first"
		Expect(lines).To(ContainElements(
			HaveSuffix("std.github.pat@v0.9.0: github.com/0xcfff/rap@policies/v0.9.0"+reason),
			infra+"//access/crm.yaml@v1.3.0: "+infra+"@v1.3.0"+reason,
			"b.yaml:4: bindings[0].policy: github.com/0xcfff/rap@policies/v1.0.0"+reason,
			"b.yaml:5: bindings[1].policy: "+infra+"@v1.2.0"+reason,
			"more.yaml:4: bindings[0].policy: "+infra+"@v1.1.0"+reason,
			ContainSubstring("more.yaml:5: bindings[1].parameters.token: required"),
		))
	})
})

// writeBinding writes a file with a binding that needs no download.
func writeBinding() string {
	GinkgoHelper()
	Expect(os.WriteFile("local.yaml", []byte(bindingHead+"id: extra\npolicy: core.render.secrets\n"), 0o644)).To(Succeed())
	return "local.yaml"
}
