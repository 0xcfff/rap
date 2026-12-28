package rap_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
	"github.com/0xcfff/rap/internal/gittest"
)

var _ = Describe("Options", func() {
	ctx := context.Background()
	const infra = "github.com/acme/infra"
	var (
		server *gittest.Server
		remote *gittest.Repository
		global string // the user's own settings file
	)
	BeforeEach(func() {
		server = gittest.NewServer()
		remote = server.Repository(infra)
		for _, name := range []string{"code", "repo", "global"} {
			remote.Commit(map[string]string{name + "/crm.yaml": policyWith("of." + name)})
		}
		remote.Git("tag", "v1.0.0")
		write(map[string]string{
			".rap/config.yaml": configHead + "lookupPaths: [../local]\nsources: { acme: " + infra + "//repo, second: " + infra + "//repo }\nresolvers: { x: { command: ./x.sh } }\n",
			".rap/x.sh":        "#!/bin/sh\necho from-repo\n",
			"local/a.yaml":     policyWith("in.repo"),
			"code/a.yaml":      policyWith("in.code"),
		})
		global = filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "rap", "config.yaml")
		Expect(os.MkdirAll(filepath.Join(filepath.Dir(global), "mine"), 0o755)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(filepath.Dir(global), "mine", "a.yaml"), []byte(policyWith("in.global")), 0o644)).To(Succeed())
		third := "{ address: " + infra + "//global, version: v1.0.0 }"
		Expect(os.WriteFile(global, []byte(configHead+"lookupPaths: [mine]\nsources: { acme: "+third+", second: "+third+", third: "+third+" }\n"), 0o644)).To(Succeed())
	})
	open := func(o rap.Options) *rap.Engine {
		GinkgoHelper()
		o.GitEnv = server.Env()
		if o.CacheDir == "" {
			o.CacheDir = "cache"
		}
		e, err := rap.New(o)
		Expect(err).NotTo(HaveOccurred())
		return e
	}
	describe := func(e *rap.Engine, ref string) string {
		GinkgoHelper()
		d, err := e.Describe(ctx, ref, nil)
		Expect(err).NotTo(HaveOccurred())
		return d.ID
	}
	readX := func(o rap.Options) (string, error) {
		GinkgoHelper()
		b, err := open(o).Resolve(ctx, []rap.Binding{{ID: "b", Policy: "core.http.bearer", Parameters: map[string]any{"token": "x://a b", "hosts": []string{"a.example.com"}}}}, rap.ReadSecrets)
		if err != nil {
			return "", err
		}
		return values(b[0])["token"].(string), nil
	}
	answer := func(value string, err error) map[string]rap.Resolver {
		return map[string]rap.Resolver{"x": func(context.Context, string) (string, error) { return value, err }}
	}

	It("win over the repository's settings, and those over the user's own, name by name", func() {
		e := open(rap.Options{Sources: map[string]rap.Source{"acme": {Address: infra + "//code"}}})
		Expect(describe(e, "acme.crm@v1.0.0")).To(Equal("of.code"))
		Expect(describe(e, "second.crm@v1.0.0")).To(Equal("of.repo"))
		Expect(describe(e, "third.crm@v1.0.0")).To(Equal("of.global"))

		Expect(readX(rap.Options{})).To(Equal("from-repo"))
		Expect(readX(rap.Options{Resolvers: answer("from-code", nil)})).To(Equal("from-code"))
	})

	It("add their lookup paths to those of the settings files", func() {
		e := open(rap.Options{LookupPaths: []string{"code"}, Offline: true})
		for _, id := range []string{"in.code", "in.repo", "in.global"} {
			d, err := e.FindPolicy(ctx, id)
			Expect(err).NotTo(HaveOccurred())
			Expect(d.ID).To(Equal(id))
		}
	})

	It("take the default version of a source from the settings", func() {
		d, err := open(rap.Options{}).FindPolicy(ctx, "of.global")
		Expect(err).NotTo(HaveOccurred())
		Expect(d.Reference).To(Equal(infra + "//global/crm.yaml@v1.0.0"))
	})

	It("take the default version of std from the options, the repository or the user, in this order", func() {
		std := server.Repository("github.com/0xcfff/rap")
		for _, v := range []string{"v1.0.0", "v2.0.0", "v3.0.0"} {
			std.Commit(map[string]string{"policies/x.yaml": policyWith("std.x") + "# " + v + "\n"})
			std.Git("tag", "policies/"+v)
		}
		found := func(o rap.Options) string {
			GinkgoHelper()
			d, err := open(o).FindPolicy(ctx, "std.x")
			Expect(err).NotTo(HaveOccurred())
			return strings.TrimPrefix(d.Reference, "github.com/0xcfff/rap//policies/x.yaml@policies/")
		}
		Expect(os.WriteFile(global, []byte(configHead+"sources: { std: { version: v1.0.0 } }\n"), 0o644)).To(Succeed())
		Expect(found(rap.Options{})).To(Equal("v1.0.0"))
		Expect(os.WriteFile(".rap/config.yaml", []byte(configHead+"sources: { std: { version: v2.0.0 } }\n"), 0o644)).To(Succeed())
		Expect(found(rap.Options{})).To(Equal("v2.0.0"))
		Expect(found(rap.Options{Sources: map[string]rap.Source{"std": {Version: "v3.0.0"}}})).To(Equal("v3.0.0"))
	})

	It("can leave out all settings files", func() {
		Expect(os.WriteFile(".rap/config.yaml", []byte("broken: ["), 0o644)).To(Succeed())
		Expect(os.WriteFile("rap.yaml", nil, 0o644)).To(Succeed())
		var warnings []string
		e := open(rap.Options{NoConfig: true, Warn: func(m string) { warnings = append(warnings, m) }})
		Expect(warnings).To(BeEmpty())
		Expect(e.InputFiles()).To(BeEmpty())
		_, err := e.Describe(ctx, "third.crm@v1.0.0", nil)
		expectProblem(err, "third.crm@v1.0.0", "", "unknown prefix third: it is not in sources of the settings, looked for in Options only;")
		_, err = e.FindPolicy(ctx, "in.repo")
		Expect(err).To(MatchError(ContainSubstring("no policy with the ID in.repo; not searched")))
	})

	It("take the cache folder from the user's own settings only", func() {
		mine, code := filepath.Join(GinkgoT().TempDir(), "mine"), "in-code"
		text := configHead + "cacheDir: " + mine + "\nsources: { third: " + infra + "//global }\n"
		Expect(os.WriteFile(global, []byte(text), 0o644)).To(Succeed())
		load := func(o rap.Options) {
			GinkgoHelper()
			o.GitEnv = server.Env()
			e, err := rap.New(o)
			Expect(err).NotTo(HaveOccurred())
			Expect(describe(e, "third.crm@v1.0.0")).To(Equal("of.global"))
		}
		load(rap.Options{CacheDir: code})
		Expect(filepath.Join(code, "repositories")).To(BeADirectory())
		Expect(mine).NotTo(BeADirectory())
		load(rap.Options{})
		Expect(filepath.Join(mine, "repositories")).To(BeADirectory())
		load(rap.Options{ConfigFile: global})

		const refused = "is possible only in your own settings file"
		Expect(os.WriteFile("given.yaml", []byte(text), 0o644)).To(Succeed())
		_, err := rap.New(rap.Options{ConfigFile: "given.yaml"})
		expectProblem(err, "given.yaml", "cacheDir", refused)
		Expect(os.WriteFile(".rap/config.yaml", []byte(text), 0o644)).To(Succeed())
		_, err = rap.New(rap.Options{})
		expectProblem(err, ".rap/config.yaml", "cacheDir", refused)
	})

	It("show the error of a resolver function, but not its value", func() {
		_, err := readX(rap.Options{Resolvers: answer("", errors.New("no such entry"))})
		expectProblem(err, `binding "b"`, "parameters.token", "x://a b: the resolver function failed: no such entry")
		_, err = readX(rap.Options{Resolvers: answer("s3cret", errors.New("cannot parse s3cret"))})
		expectProblem(err, `binding "b"`, "parameters.token", "x://a b: the resolver function failed; its error is not shown, as it has the value in it")
	})

	It("call a resolver function once for each pointer, with the whole pointer", func() {
		var got []string
		e := open(rap.Options{Resolvers: map[string]rap.Resolver{"x": func(_ context.Context, pointer string) (string, error) {
			got = append(got, pointer)
			return "value\n", nil
		}}})
		for range 2 {
			b, err := e.Resolve(ctx, []rap.Binding{{ID: "b", Policy: "core.render.secrets", Parameters: map[string]any{"a": "x://a", "b": "x://a"}}}, rap.ReadSecrets)
			Expect(err).NotTo(HaveOccurred())
			Expect(values(b[0])).To(HaveKeyWithValue("a", "value\n"))
		}
		Expect(got).To(Equal([]string{"x://a"}))
	})

	DescribeTable("that are wrong are errors of New", func(o rap.Options, field, reason string) {
		_, err := rap.New(o)
		expectProblem(err, "Options", field, reason)
	},
		Entry("both kinds of settings", rap.Options{NoConfig: true, ConfigFile: "x"}, "NoConfig", "cannot be used together with ConfigFile"),
		Entry("an empty lookup path", rap.Options{LookupPaths: []string{"a", ""}}, "LookupPaths[1]", "must not be empty"),
		Entry("core", rap.Options{Sources: map[string]rap.Source{"core": {Address: infra + "//a"}}}, "Sources.core", "is built in and cannot be redefined"),
		Entry("std", rap.Options{Sources: map[string]rap.Source{"std": {Address: infra + "//a"}}}, "Sources.std.Address", "is built in and cannot be changed; only a default version can be given"),
		Entry("std with an address and a version", rap.Options{Sources: map[string]rap.Source{"std": {Address: "github.com/0xcfff/rap//policies", Version: "v1.0.0"}}}, "Sources.std.Address", "is built in and cannot be changed"),
		Entry("std with nothing", rap.Options{Sources: map[string]rap.Source{"std": {}}}, "Sources.std.Version", "is required"),
		Entry("std with a branch", rap.Options{Sources: map[string]rap.Source{"std": {Version: "main"}}}, "Sources.std.Version", "must be a version such as v1.0.0 or a full commit ID"),
		Entry("std with the whole tag", rap.Options{Sources: map[string]rap.Source{"std": {Version: "policies/v1.0.0"}}}, "Sources.std.Version", "must be a version such as v1.0.0 or a full commit ID"),
		Entry("core with only a version", rap.Options{Sources: map[string]rap.Source{"core": {Version: "v1.0.0"}}}, "Sources.core", "is built in and cannot be redefined"),
		Entry("a dotted prefix", rap.Options{Sources: map[string]rap.Source{"s3cret.x": {Address: infra + "//a"}}}, "Sources", "wrong name"),
		Entry("no address", rap.Options{Sources: map[string]rap.Source{"a": {}}}, "Sources.a.Address", "must be a repository and a folder"),
		Entry("credentials", rap.Options{Sources: map[string]rap.Source{"a": {Address: "user:s3cret@github.com/a/b//c"}}}, "Sources.a.Address", "must be a repository and a folder"),
		Entry("a URL with credentials", rap.Options{Sources: map[string]rap.Source{"a": {Address: "https://s3cret/a//b"}}}, "Sources.a.Address", "must be a repository and a folder"),
		Entry("a folder outside", rap.Options{Sources: map[string]rap.Source{"a": {Address: infra + "//../s3cret"}}}, "Sources.a.Address", "must be a path in the repository"),
		Entry("an option as version", rap.Options{Sources: map[string]rap.Source{"a": {Address: infra + "//a", Version: "--s3cret"}}}, "Sources.a.Version", "must be the name of a tag or a full commit ID"),
		Entry("env", rap.Options{Resolvers: map[string]rap.Resolver{"env": nil}}, "Resolvers.env", "is built in and cannot be redefined"),
		Entry("file", rap.Options{Resolvers: map[string]rap.Resolver{"file": nil}}, "Resolvers.file", "is built in and cannot be redefined"),
		Entry("a scheme with ://", rap.Options{Resolvers: map[string]rap.Resolver{"x://": nil}}, "Resolvers", "wrong name"),
		Entry("no function", rap.Options{Resolvers: map[string]rap.Resolver{"x": nil}}, "Resolvers.x", "must not be nil"),
		Entry("a time below zero", rap.Options{DownloadTimeout: -time.Second}, "DownloadTimeout", "must not be negative"),
		Entry("a variable without a value", rap.Options{GitEnv: []string{"s3cret"}}, "GitEnv[0]", "NAME=value"),
	)
})
