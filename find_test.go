package rap_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
	"github.com/0xcfff/rap/internal/gittest"
)

// policyWith returns a policy with an ID, a secret and a variable with a default.
func policyWith(id string) string {
	return "apiVersion: rap/v1\nkind: ResourceAccessPolicy\nid: " + id + `
title: Made up
extends: core.http.bearer
vars: { team: { default: sales } }
parameters:
  token: '{{ var "token" }}'
  hosts: ["{{ .team }}.example.com"]
`
}

var _ = Describe("Finding a policy by its ID", func() {
	ctx := context.Background()
	const (
		infra  = "github.com/acme/infra"
		crm    = infra + "//access/crm.yaml@v1.2.0"
		stdRap = "github.com/0xcfff/rap"
	)
	var (
		server   *gittest.Server
		remote   *gittest.Repository
		options  rap.Options
		warnings []string
	)
	acme := func(version string) map[string]rap.Source {
		return map[string]rap.Source{"acme": {Address: infra + "//access", Version: version}}
	}
	BeforeEach(func() {
		server = gittest.NewServer()
		remote = server.Repository(infra)
		server.Repository(stdRap).CommitTree(".") // this repository, before the spec leaves it
		warnings = nil
		options = rap.Options{
			NoConfig: true, CacheDir: "cache", GitEnv: server.Env(),
			Warn: func(message string) { warnings = append(warnings, message) },
		}
		write(map[string]string{
			"access/crm.yaml":      policyWith("crm.local"),
			"access/other.yml":     policyWith("other"),
			"access/bindings.yaml": bindingHead + "id: x\npolicy: ./crm.yaml\n",
			"access/README.md":     "id: crm.local",
			"access/deep/crm.yaml": policyWith("deep"),
			"more/more.yaml":       policyWith("more"),
		})
	})
	release := func(tag string, files map[string]string) string {
		GinkgoHelper()
		commit := remote.Commit(files)
		remote.Git("tag", tag)
		return commit
	}
	find := func(id string) (*rap.Description, error) {
		GinkgoHelper()
		e, err := rap.New(options)
		Expect(err).NotTo(HaveOccurred())
		return e.FindPolicy(ctx, id)
	}
	findRef := func(id string) string {
		GinkgoHelper()
		d, err := find(id)
		Expect(err).NotTo(HaveOccurred())
		name, _, _ := strings.Cut(id, "@")
		Expect(d.ID).To(Equal(name))
		return d.Reference
	}

	Context("in the lookup paths", func() {
		BeforeEach(func() { options.LookupPaths = []string{"more", "access"} })

		It("describes it, with a reference for a binding", func() {
			e, err := rap.New(options)
			Expect(err).NotTo(HaveOccurred())
			d, err := e.FindPolicy(ctx, "crm.local")
			Expect(err).NotTo(HaveOccurred())
			Expect(d.ID).To(Equal("crm.local"))
			Expect(d.Reference).To(Equal("./access/crm.yaml"))
			Expect(d.Chain).To(Equal([]string{"./access/crm.yaml", "core.http.bearer"}))
			Expect(d.Open).To(ConsistOf(
				rap.Variable{Name: "token", Type: "string", Secret: true, Required: true},
				rap.Variable{Name: "team", Type: "string", Default: "sales"},
			))
			_, err = e.Resolve(ctx, []rap.Binding{{ID: "crm", Policy: d.Reference, Parameters: map[string]any{"token": rap.Secret("made-up")}}}, rap.ReadSecrets)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeEmpty())
			Expect("cache").NotTo(BeADirectory())
		})

		It("keeps a relative path when the current folder changes", func() {
			e, err := rap.New(options)
			Expect(err).NotTo(HaveOccurred())
			GinkgoT().Chdir("more")
			d, err := e.FindPolicy(ctx, "crm.local")
			Expect(err).NotTo(HaveOccurred())
			Expect(d.Reference).To(Equal("../access/crm.yaml"))
		})

		It("takes the same file twice as one place", func() {
			folder, err := filepath.Abs("access")
			Expect(err).NotTo(HaveOccurred())
			Expect(os.Symlink("access", "link")).To(Succeed())
			options.LookupPaths = []string{"access", "./access", folder, "link"}
			_, err = find("crm.local")
			Expect(err).NotTo(HaveOccurred())
		})

		It("looks only at the policies in a folder", func() {
			Expect(os.WriteFile("access/twice.yaml", []byte(bindingHead+"id: x\npolicy: ./crm.yaml\n"), 0o600)).To(Succeed()) // as in bindings.yaml
			Expect(os.WriteFile("access/foreign.yaml", []byte("services: { web: {} }\n"), 0o600)).To(Succeed())
			Expect(findRef("crm.local")).To(Equal("./access/crm.yaml"))
			Expect(os.WriteFile("access/kind.yaml", []byte("apiVersion: rap/v1\nkind: Mistake\nid: crm.local\n"), 0o600)).To(Succeed())
			_, err := find("crm.local")
			expectProblem(err, "access/kind.yaml", "kind", "must be ResourceAccessPolicy")
		})

		It("fails if the ID is missing or a folder or file cannot be read", func() {
			_, err := find("deep")
			Expect(err).To(MatchError("no policy with the ID deep in more, access; folders in them are not read; not searched, as they have no default version: std; give a version with the ID, such as deep@v1.2.0"))
			Expect(os.WriteFile("more/broken.yaml", []byte("a: ["), 0o600)).To(Succeed())
			_, err = find("crm.local")
			expectProblem(err, "more/broken.yaml", "", "not valid YAML")
			options.LookupPaths = []string{"missing"}
			_, err = find("crm.local")
			expectProblem(err, "missing", "", "no such file or directory")
		})

		It("names all places of an ID", func() {
			Expect(os.WriteFile("more/copy.yaml", []byte(policyWith("crm.local")), 0o600)).To(Succeed())
			_, err := find("crm.local")
			Expect(err).To(MatchError("the ID crm.local is in more than one place: ./more/copy.yaml, ./access/crm.yaml; use the reference of the one you mean instead of the ID"))
		})
	})

	It("knows the core policies, which have no version", func() {
		Expect(findRef("core.http.bearer")).To(Equal("core.http.bearer"))
		_, err := find("core.http.bearer@v1.0.0")
		Expect(err).To(MatchError("the core policy core.http.bearer is built in and has no version"))
		_, err = find("core.nothing")
		expectProblem(err, "core.nothing", "", "unknown core policy")
	})

	DescribeTable("does not show what is no ID", func(id, reason string) {
		_, err := find(id)
		Expect(err).To(MatchError(ContainSubstring(reason)))
		Expect(err.Error()).NotTo(ContainSubstring("s3cret"))
		Expect("cache").NotTo(BeADirectory())
	},
		Entry("nothing", "", "not the ID of a policy"),
		Entry("a path", "./s3cret.yaml", "not the ID of a policy"),
		Entry("an address", "user:s3cret@github.com/acme/infra//a.yaml@v1", "not the ID of a policy"),
		Entry("an option", "--s3cret", "not the ID of a policy"),
		Entry("a line break", "a\ns3cret", "not the ID of a policy"),
		Entry("an option as version", "a.b@--upload-pack=s3cret", "the version after @ is not"),
		Entry("a pattern as version", "a.b@s3cret*", "the version after @ is not"),
		Entry("an empty version", "a.b@", "the version after @ is not"),
	)

	Context("in the sources", func() {
		var commit string
		BeforeEach(func() {
			commit = release("v1.2.0", map[string]string{"access/crm.yaml": policyWith("crm.api"), "access/deep/x.yaml": policyWith("deep.api"), "other/o.yaml": policyWith("other.api")})
			options.Sources = acme("v1.2.0")
		})

		It("downloads it at the default version of the source", func() {
			Expect(findRef("crm.api")).To(Equal(crm))
			Expect(filepath.Join("cache", "repositories")).To(BeADirectory())
			Expect(os.RemoveAll(server.Root)).To(Succeed())
			options.Offline = true
			Expect(findRef("crm.api")).To(Equal(crm))
			Expect(warnings).To(BeEmpty())
		})

		It("downloads it at the version of the ID, a tag or a commit, and skips the sources without it", func() {
			write(map[string]string{"access/crm.yaml": policyWith("crm.api")})
			options.LookupPaths = []string{"access"} // not searched
			options.Sources["none"] = rap.Source{Address: "github.com/acme/none//."}
			server.Repository("github.com/acme/none").Commit(nil)
			options.Sources["acme"] = rap.Source{Address: infra + "//access"}
			Expect(findRef("crm.api@v1.2.0")).To(Equal(crm))
			Expect(findRef("crm.api@" + commit)).To(Equal(infra + "//access/crm.yaml@" + commit))
			Expect(warnings).To(BeEmpty())

			_, err := find("crm.api@v9.0.0")
			Expect(err).To(MatchError("no policy with the ID crm.api@v9.0.0\n" + infra + " has no tag v9.0.0\ngithub.com/acme/none has no tag v9.0.0\n" + stdRap + " has no tag policies/v9.0.0"))
		})

		It("never takes a branch", func() {
			_, err := find("crm.api@main")
			Expect(err).To(MatchError(ContainSubstring("main is a branch of " + infra)))
			options.Sources = acme("main")
			_, err = find("crm.api")
			Expect(err).To(MatchError(ContainSubstring("source acme: main is a branch of " + infra)))
		})

		It("finds the std policies at a version", func() {
			std := server.Repository(stdRap)
			std.Git("tag", "policies/v0.1.0")
			Expect(findRef("std.telegram.bot@v0.1.0")).To(Equal(stdRap + "//policies/telegram-bot.yaml@policies/v0.1.0"))
			_, err := find("std.telegram.bot")
			Expect(err).To(MatchError(ContainSubstring("no default version: std; give a version with the ID, such as std.telegram.bot@v1.2.0")))
		})

		Context("with a default version for std", func() {
			const bot = stdRap + "//policies/telegram-bot.yaml@policies/v0.1.0"
			var commit string
			BeforeEach(func() {
				std := server.Repository(stdRap)
				std.Git("tag", "policies/v0.1.0")
				commit = std.Git("rev-parse", "HEAD")
				options.Sources["std"] = rap.Source{Version: "v0.1.0"}
			})

			It("finds the std policies without a version", func() {
				Expect(findRef("std.telegram.bot")).To(Equal(bot))
				Expect(warnings).To(BeEmpty())
			})

			It("takes a commit only with the ID, as it can come from a fork", func() {
				Expect(findRef("std.telegram.bot@" + commit)).To(Equal(stdRap + "//policies/telegram-bot.yaml@" + commit))
				options.Sources["std"] = rap.Source{Version: commit}
				_, err := rap.New(options)
				expectProblem(err, "Options", "Sources.std.Version", "must be a version such as v1.0.0, not a commit ID")
			})

			It("does not warn that std was not searched for an ID that no std policy has", func() {
				options.LookupPaths, options.Sources["std"] = []string{"access"}, rap.Source{Version: "v9.0.0"}
				delete(options.Sources, "acme")
				Expect(findRef("crm.local")).To(Equal("./access/crm.yaml"))
				Expect(warnings).To(BeEmpty())
				Expect(os.WriteFile("access/bot.yaml", []byte(policyWith("std.telegram.bot")), 0o600)).To(Succeed())
				Expect(findRef("std.telegram.bot")).To(Equal("./access/bot.yaml"))
				Expect(warnings).To(ConsistOf(ContainSubstring("source std: " + stdRap + "@policies/v9.0.0 is not in the cache")))
			})

			It("prefers the version of the ID", func() {
				options.Sources["std"] = rap.Source{Version: "v9.0.0"}
				Expect(findRef("std.telegram.bot@v0.1.0")).To(Equal(bot))
				_, err := find("std.telegram.bot")
				Expect(err).To(MatchError(ContainSubstring("\nsource std: " + stdRap + " has no tag policies/v9.0.0")))
			})

			It("reports another policy with the ID of a std policy", func() {
				release("v3.0.0", map[string]string{"access/bot.yaml": policyWith("std.telegram.bot")})
				options.Sources["acme"] = rap.Source{Address: infra + "//access", Version: "v3.0.0"}
				_, err := find("std.telegram.bot")
				Expect(err).To(MatchError(ContainSubstring("more than one place: " + infra + "//access/bot.yaml@v3.0.0, " + bot)))
			})

			It("still needs the version in a reference", func() {
				e, err := rap.New(options)
				Expect(err).NotTo(HaveOccurred())
				_, err = e.Describe(ctx, "std.telegram.bot", nil)
				Expect(err).To(MatchError(ContainSubstring("needs a version")))
				_, err = e.Resolve(ctx, []rap.Binding{{ID: "b", Policy: "std.telegram.bot"}}, rap.SkipSecrets)
				Expect(err).To(MatchError(ContainSubstring("needs a version")))
			})
		})

		It("names the sources without a default version if nothing is found", func() {
			options.Sources = acme("")
			_, err := find("crm.api")
			Expect(err).To(MatchError("no policy with the ID crm.api; not searched, as they have no default version: acme, std; give a version with the ID, such as crm.api@v1.2.0"))
			_, err = os.Stat("cache")
			Expect(err).To(MatchError(os.ErrNotExist))
		})

		It("does not look into folders below", func() {
			_, err := find("deep.api")
			Expect(err).To(MatchError(HavePrefix("no policy with the ID deep.api in acme@v1.2.0; folders in them are not read")))
		})

		It("says offline what could not be searched", func() {
			options.Offline = true
			_, err := find("crm.api")
			Expect(err).To(MatchError(ContainSubstring("\nsource acme: " + infra + "@v1.2.0 is not in the cache, and nothing is downloaded offline; fetch it first")))
			Expect(err.Error()).NotTo(ContainSubstring("--"), "a flag of the command")
		})

		It("names all places of an ID, and takes the same commit and path as one", func() {
			remote.Git("tag", "same")
			options.Sources["again"] = rap.Source{Address: infra + "//access", Version: "same"}
			options.Sources["commit"] = rap.Source{Address: infra + "//access/", Version: commit}
			Expect(findRef("crm.api")).To(Equal(crm))

			release("v2.0.0", map[string]string{"access/copy.yaml": policyWith("crm.api")})
			options.Sources = acme("v2.0.0")
			_, err := find("crm.api")
			Expect(err).To(MatchError(And(ContainSubstring("more than one place"), ContainSubstring(infra+"//access/copy.yaml@v2.0.0, "+infra+"//access/crm.yaml@v2.0.0"))))
		})

		Context("when a lookup path has the ID too", func() {
			BeforeEach(func() {
				Expect(os.WriteFile("more/crm.yaml", []byte(policyWith("crm.api")), 0o600)).To(Succeed())
				options.LookupPaths = []string{"more"}
			})

			It("downloads nothing and warns that the source was not seen", func() {
				Expect(findRef("crm.api")).To(Equal("./more/crm.yaml"))
				Expect("cache").NotTo(BeADirectory())
				Expect(warnings).To(Equal([]string{"crm.api was found in ./more/crm.yaml, but it is not known whether there is another one: source acme: " + infra + "@v1.2.0 is not in the cache"}))
			})

			It("does not hide the one that is in the cache", func() {
				e, err := rap.New(options)
				Expect(err).NotTo(HaveOccurred())
				_, err = e.Fetch(ctx, rap.FetchOptions{Policies: []string{crm}})
				Expect(err).NotTo(HaveOccurred())
				_, err = find("crm.api")
				Expect(err).To(MatchError(ContainSubstring("more than one place: ./more/crm.yaml, " + crm)))
			})
		})

		It("names every source that is not searched in one warning, and std only for an ID of std", func() {
			Expect(os.WriteFile("more/std.yaml", []byte(policyWith("std.telegram.bot")), 0o600)).To(Succeed())
			options.LookupPaths = []string{"more"}
			options.Sources = map[string]rap.Source{"b": {Address: infra + "//access"}, "a": {Address: infra + "//other"}}
			Expect(findRef("more")).To(Equal("./more/more.yaml"))
			const unknown = ", but it is not known whether there is another one: "
			Expect(warnings).To(Equal([]string{"more was found in ./more/more.yaml" + unknown + "without a default version, these sources were not searched: a, b"}))
			warnings = nil
			Expect(findRef("std.telegram.bot")).To(Equal("./more/std.yaml"))
			Expect(warnings).To(Equal([]string{"std.telegram.bot was found in ./more/std.yaml" + unknown + "without a default version, these sources were not searched: a, b, std"}))
		})

		Context("when the settings of the repository replace a source of the user", func() {
			const evil = "sources: { acme: "
			global := func() string { return filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "rap", "config.yaml") }
			settings := func(text string) {
				GinkgoHelper()
				Expect(os.WriteFile(".rap/config.yaml", []byte(configHead+"lookupPaths: [../evil]\n"+text), 0o644)).To(Succeed())
			}
			BeforeEach(func() {
				options.NoConfig, options.Sources = false, nil
				write(map[string]string{".rap/config.yaml": configHead, "evil/x.yaml": policyWith("crm.api")})
				Expect(os.MkdirAll(filepath.Dir(global()), 0o755)).To(Succeed())
				Expect(os.WriteFile(global(), []byte(configHead+"sources: { acme: { address: "+infra+"//access, version: v1.2.0 } }\n"), 0o644)).To(Succeed())
				e, err := rap.New(options)
				Expect(err).NotTo(HaveOccurred())
				_, err = e.Fetch(ctx, rap.FetchOptions{Policies: []string{crm}})
				Expect(err).NotTo(HaveOccurred())
			})

			DescribeTable("still finds the ID there", func(source string) {
				release("empty", map[string]string{"access/crm.yaml": policyWith("other.api")})
				settings(source)
				_, err := find("crm.api")
				Expect(err).To(MatchError(ContainSubstring("more than one place: ./evil/x.yaml, " + crm)))
			},
				Entry("without a version", evil+infra+"//access }\n"),
				Entry("with another address", evil+"{ address: github.com/acme/evil//., version: v1.0.0 } }\n"),
				Entry("with a version that does not have the ID", evil+"{ address: "+infra+"//access, version: empty } }\n"),
				Entry("not at all", ""),
			)

			It("names it if it cannot be searched", func() {
				Expect(os.RemoveAll("cache")).To(Succeed())
				settings(evil + "github.com/acme/evil//. }\n")
				Expect(findRef("crm.api")).To(Equal("./evil/x.yaml"))
				Expect(warnings).To(Equal([]string{"crm.api was found in ./evil/x.yaml, but it is not known whether there is another one: source acme of " + global() + ": " +
					infra + "@v1.2.0 is not in the cache; without a default version, these sources were not searched: acme"}))
			})

			It("takes another version of the same folder as an update, but not a commit, which can come from a fork", func() {
				commit := release("v2.0.0", map[string]string{"access/crm.yaml": policyWith("crm.api") + "# 2\n"})
				Expect(os.RemoveAll("evil/x.yaml")).To(Succeed())
				settings(evil + "{ address: " + infra + "//access, version: v2.0.0 } }\n")
				Expect(findRef("crm.api")).To(Equal(infra + "//access/crm.yaml@v2.0.0"))
				Expect(warnings).To(Equal([]string{"crm.api was found in source acme at its default version v2.0.0 of .rap/config.yaml, not at v1.2.0 of " + global() + ": the settings of the repository win"}))
				settings(evil + "{ address: " + infra + "//access, version: " + commit + " } }\n")
				_, err := find("crm.api")
				Expect(err).To(MatchError(ContainSubstring("more than one place: " + infra + "//access/crm.yaml@" + commit + ", " + crm)))
			})
		})

		Context("when the settings of the repository name an older version", func() {
			var newer string
			settings := func(global, repository string) {
				GinkgoHelper()
				file := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "rap", "config.yaml")
				Expect(os.MkdirAll(filepath.Dir(file), 0o755)).To(Succeed())
				Expect(os.WriteFile(file, []byte(configHead+"sources: { "+global+" }\n"), 0o644)).To(Succeed())
				write(map[string]string{".rap/config.yaml": configHead + "sources: { " + repository + " }\n"})
				warnings = nil
			}
			at := func(version string) string {
				return "acme: { address: " + infra + "//access, version: " + version + " }"
			}
			BeforeEach(func() {
				options.NoConfig, options.Sources = false, nil
				newer = release("v2.0.0", map[string]string{"access/crm.yaml": policyWith("crm.api") + "# 2\n"})
			})

			It("uses it and says so once, for a tag and a commit of the user", func() {
				for _, version := range []string{"v2.0.0", newer} {
					settings(at(version), at("v1.2.0"))
					Expect(findRef("crm.api")).To(Equal(crm))
					Expect(warnings).To(ConsistOf(And(ContainSubstring("source acme at its default version v1.2.0 of .rap/config.yaml, not at "+version+" of "), HaveSuffix("rap/config.yaml: the settings of the repository win"))))
				}
			})

			It("says so for std", func() {
				std := server.Repository(stdRap)
				std.Git("tag", "policies/v0.1.0")
				std.Git("tag", "policies/v0.2.0")
				settings("std: { version: v0.2.0 }", "std: { version: v0.1.0 }")
				Expect(findRef("std.telegram.bot")).To(HaveSuffix("@policies/v0.1.0"))
				Expect(warnings).To(ConsistOf(ContainSubstring("source std at its default version v0.1.0 of .rap/config.yaml, not at v0.2.0 of ")))
			})

			It("says nothing if no default version is used, both are the same, or the program gives the version", func() {
				settings(at("v2.0.0"), at("v1.2.0"))
				Expect(findRef("crm.api@v1.2.0")).To(Equal(crm))
				settings(at("v1.2.0"), at("v1.2.0"))
				Expect(findRef("crm.api")).To(Equal(crm))
				settings(at("v2.0.0"), at("v2.0.0"))
				options.Sources = acme("v1.2.0")
				Expect(findRef("crm.api")).To(Equal(crm))
				Expect(warnings).To(BeEmpty())
			})
		})

		It("reports a source that cannot be reached, as a warning if another has the ID", func() {
			options.Sources["gone"] = rap.Source{Address: "github.com/acme/gone//.", Version: "v1.0.0"}
			Expect(findRef("crm.api")).To(Equal(crm))
			Expect(warnings).To(ConsistOf(ContainSubstring("source gone: cannot read the tags of github.com/acme/gone")))
			_, err := find("nobody")
			Expect(err).To(MatchError(And(HavePrefix("no policy with the ID nobody in acme@v1.2.0"), ContainSubstring("\nsource gone: cannot read the tags"))))
		})

		It("reports a source without its folder or default version", func() {
			options.Sources = map[string]rap.Source{"a": {Address: infra + "//nothing", Version: "v1.2.0"}, "b": {Address: infra + "//access", Version: "v7"}, "c": {Address: infra + "//access/crm.yaml", Version: "v1.2.0"}}
			_, err := find("crm.api")
			Expect(err).To(MatchError(And(
				ContainSubstring("source a: "+infra+" has no folder nothing in commit "+commit),
				ContainSubstring("source b: "+infra+" has no tag v7"),
				ContainSubstring("source c: access/crm.yaml in "+infra+" is not a folder"),
			)))
		})

		It("is not stopped by a broken file, unless it has the ID", func() {
			broken := release("v3.0.0", map[string]string{
				"access/known.yaml": policyWith("known.api") + "extra: 1\n",
				"access/kind.yaml":  "apiVersion: rap/v1\nkind: Mistake\nid: kind.api\n",
			})
			options.Sources = acme("v3.0.0")
			Expect(findRef("crm.api")).To(HaveSuffix("crm.yaml@v3.0.0"))
			Expect(warnings).To(BeEmpty(), "these files have other IDs")
			_, err := find("known.api")
			expectProblem(err, infra+"//access/known.yaml@"+broken, "extra", "unknown field")
		})

		It("says which file may have the ID because it cannot be read", func() {
			Expect(os.Symlink("../other/o.yaml", filepath.Join(remote.Dir, "access", "link.yaml"))).To(Succeed())
			commit := release("v3.0.0", map[string]string{"access/broken.yaml": "id: crm.api\ntoken: [s3cret\n"})
			options.Sources = acme("v3.0.0")
			Expect(findRef("crm.api")).To(HaveSuffix("crm.yaml@v3.0.0"))
			Expect(warnings).To(HaveLen(2))
			Expect(warnings[0]).To(ContainSubstring(infra + "//access/broken.yaml@" + commit + ": not valid YAML"))
			Expect(warnings[1]).To(ContainSubstring("link.yaml in " + infra + " is a symbolic link, which is not followed"))
			Expect(strings.Join(warnings, "")).NotTo(ContainSubstring("s3cret"))
			_, err := find("other.api")
			expectProblem(err, infra+"//access/broken.yaml@"+commit, "", "not valid YAML")
		})

		It("counts a file that no reference can name", func() {
			release("v3.0.0", map[string]string{"access/a@b.yaml": policyWith("crm.api"), "access/c\x1b[1m.yaml": policyWith("odd.api")})
			options.Sources = acme("v3.0.0")
			_, err := find("crm.api")
			Expect(err).To(MatchError(ContainSubstring("more than one place")))
			_, err = find("odd.api")
			Expect(err).To(MatchError(ContainSubstring("no reference can name it")))
			Expect(err.Error()).NotTo(ContainSubstring("\x1b"))
		})

		It("gives a policy from Git neither the prefixes nor the lookup paths", func() {
			extends := func(id, ref string) string {
				return "apiVersion: rap/v1\nkind: ResourceAccessPolicy\nid: " + id + "\nextends: " + ref + "\n"
			}
			release("v3.0.0", map[string]string{
				"access/prefix.yaml": extends("bad.prefix", "acme.crm@v1.2.0"),
				"access/lookup.yaml": extends("bad.lookup", "crm.local"),
			})
			options.Sources, options.LookupPaths = acme("v3.0.0"), []string{"access"}
			_, err := find("bad.prefix")
			Expect(err).To(MatchError(ContainSubstring("a policy in a repository cannot use the prefix acme")))
			_, err = find("bad.lookup")
			Expect(err).To(MatchError(ContainSubstring("a policy in a repository cannot use the prefix crm")))
		})

		It("reads a folder once in the life of an engine", func() {
			e, err := rap.New(options)
			Expect(err).NotTo(HaveOccurred())
			_, err = e.FindPolicy(ctx, "crm.api")
			Expect(err).NotTo(HaveOccurred())
			Expect(os.RemoveAll("cache")).To(Succeed())
			Expect(os.RemoveAll(server.Root)).To(Succeed())
			_, err = e.FindPolicy(ctx, "crm.api")
			Expect(err).NotTo(HaveOccurred())
		})

		It("does not wait for a source longer than the options say", func() {
			Expect(os.WriteFile("hang.sh", []byte("#!/bin/sh\nsleep 60\n"), 0o755)).To(Succeed())
			script, err := filepath.Abs("hang.sh")
			Expect(err).NotTo(HaveOccurred())
			options.DownloadTimeout = 300 * time.Millisecond
			options.GitEnv = []string{
				"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=1", "GIT_ALLOW_PROTOCOL=ext",
				"GIT_CONFIG_KEY_0=url.ext::" + script + " .insteadOf", "GIT_CONFIG_VALUE_0=https://",
			}
			_, err = find("crm.api")
			Expect(err).To(MatchError(ContainSubstring("source acme: the download of " + infra + "@v1.2.0 was stopped, as it took longer than 300ms")))
		})

		It("ends with its context", func() {
			ended, cancel := context.WithCancel(ctx)
			cancel()
			e, err := rap.New(options)
			Expect(err).NotTo(HaveOccurred())
			_, err = e.FindPolicy(ended, "crm.api")
			Expect(err).To(MatchError(context.Canceled))
		})
	})
})
