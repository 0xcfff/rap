package source_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/gittest"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/source"
)

const (
	infra = "github.com/acme/infra"
	std   = "github.com/0xcfff/rap"
)

// policyText returns a policy whose ID says what it extends: so it is another
// one on each level.
func policyText(extends string) string {
	id := "of-" + regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(extends, "-")
	return "apiVersion: rap/v1\nkind: ResourceAccessPolicy\nid: " + id + "\nextends: " + extends + "\nparameters:\n  token: '{{ var \"token\" }}'\n"
}

func config(sources map[string]string) *document.Config {
	c := &document.Config{Source: diag.Source{File: "config.yaml"}, Sources: map[string]document.Source{}}
	for prefix, address := range sources {
		c.Sources[prefix] = document.Source{Address: address}
	}
	return c
}

var _ = Describe("Loader", func() {
	var (
		ctx         = context.Background()
		server      *gittest.Server
		remote      *gittest.Repository
		loader      *source.Loader
		commit      string // of infra
		stdCommit   string
		fromCommand = policy.Address{}
	)
	BeforeEach(func() {
		server = gittest.NewServer()
		remote = server.Repository(infra)
		commit = remote.Commit(map[string]string{
			"access/crm.yaml":             policyText("../shared/base.yaml"),
			"shared/base.yaml":            policyText("core.http.bearer"),
			"access/policies/a-b.yaml":    policyText("core.http.bearer"),
			"access/policies/broken.yaml": "kind: s3cret\n",
			"root.yaml":                   policyText("core.http.bearer"),
			"x.tmpl":                      "template",
		})
		remote.Git("tag", "v1.2.0")
		remote.Git("tag", "@acme/access@1.2.0")
		r := server.Repository(std)
		stdCommit = r.Commit(map[string]string{"policies/telegram-bot.yaml": policyText("core.http.token")})
		r.Git("tag", "policies/v1.0.0")
		r.Git("tag", "v2.0.0")
		var err error
		loader, err = source.NewLoader(&git.Store{Dir: filepath.Join(GinkgoT().TempDir(), "cache"), Env: server.Env()}, "here and there",
			config(map[string]string{"acme": infra + "//access/policies"}),
			config(map[string]string{"acme": infra + "//shared", "root": "GitHub.com/acme/infra//."}))
		Expect(err).NotTo(HaveOccurred())
	})

	DescribeTable("finds", func(ref func() string, repository, path string) {
		p, err := loader.Load(ctx, ref(), fromCommand)
		Expect(err).NotTo(HaveOccurred())
		want := policy.Address{Repository: repository, Commit: commit, Path: path}
		if repository == std {
			want.Commit = stdCommit
		}
		Expect(p.Address).To(Equal(want))
		Expect(p.Policy.Source.File).To(Equal(want.String()))
	},
		Entry("a full address with a tag", func() string { return infra + "//access/crm.yaml@v1.2.0" }, infra, "access/crm.yaml"),
		Entry("a full address with a commit", func() string { return infra + "//access/crm.yaml@" + commit }, infra, "access/crm.yaml"),
		Entry("a tag that contains @", func() string { return infra + "//access/crm.yaml@@acme/access@1.2.0" }, infra, "access/crm.yaml"),
		Entry("a host in upper case", func() string { return "GitHub.com/acme/infra//root.yaml@v1.2.0" }, infra, "root.yaml"),
		Entry("a short name", func() string { return "acme.a.b@v1.2.0" }, infra, "access/policies/a-b.yaml"),
		Entry("a short name for the top folder", func() string { return "root.root@v1.2.0" }, infra, "root.yaml"),
		Entry("a std policy", func() string { return "std.telegram.bot@v1.0.0" }, std, "policies/telegram-bot.yaml"),
		Entry("a std policy with a commit", func() string { return "std.telegram.bot@" + stdCommit }, std, "policies/telegram-bot.yaml"),
	)

	DescribeTable("rejects", func(ref, reason string) {
		_, err := loader.Load(ctx, ref, fromCommand)
		Expect(err).To(MatchError(ContainSubstring(reason)))
		Expect(err.Error()).NotTo(ContainSubstring("s3cret"))
	},
		Entry("a branch", infra+"//root.yaml@main", "main is a branch"),
		Entry("a short name with a branch", "acme.a.b@main", "main is a branch"),
		Entry("a std policy with a branch", "std.telegram.bot@main", "version such as v1.0.0"),
		Entry("a full address without a version", infra+"//root.yaml", "needs a version"),
		Entry("a full address with an empty version", infra+"//root.yaml@", "needs a version"),
		Entry("a short name without a version", "std.telegram.bot", "needs a version"),
		Entry("a std policy with the whole tag", "std.telegram.bot@policies/v1.0.0", "version such as v1.0.0"),
		Entry("a tag of the tool", "std.telegram.bot@v2.0.0", "has no tag policies/v2.0.0"),
		Entry("a short commit", "std.telegram.bot@abcdef1", "full commit ID"),
		Entry("a missing file", infra+"//no.yaml@v1.2.0", "has no file no.yaml"),
		Entry("an unknown prefix", "other.crm@v1.0.0", "unknown prefix other: it is not in sources of the settings, looked for in here and there"),
		Entry("a file without ./", "policy.yaml", "./"),
		Entry("an absolute path", "/etc/policy.yaml", "./"),
		Entry("a single word", "s3cret", "not a known reference"),
		Entry("a URL", "https://github.com/acme/infra//root.yaml@v1.2.0", "without https://"),
		Entry("credentials", "user:s3cret@github.com/acme/infra//root.yaml@v1.2.0", "must not contain a user or password"),
		Entry("a transport", "ext::touch s3cret//root.yaml@v1.2.0", "without https://"),
		Entry("an option as repository", "--upload-pack=x/y//root.yaml@v1.2.0", "host and a path"),
		Entry("an option inside the repository", "github.com/-x//root.yaml@v1.2.0", "host and a path"),
		Entry("a repository out of the cache", "github.com/../..//root.yaml@v1.2.0", "host and a path"),
		Entry("a local repository", "///etc//root.yaml@v1.2.0", "host and a path"),
		Entry("a host alone", "github.com//root.yaml@v1.2.0", "host and a path"),
		Entry("an option as path", infra+"//--help@v1.2.0", "must be a path in the repository"),
		Entry("a path out of the repository", infra+"//../x.yaml@v1.2.0", "must be a path in the repository"),
		Entry("a path out in the middle", infra+"//a/../../x.yaml@v1.2.0", "must be a path in the repository"),
		Entry("an absolute path in it", infra+"///etc/passwd@v1.2.0", "must be a path in the repository"),
		Entry("a line break in the path", infra+"//a\nb@v1.2.0", "must be a path in the repository"),
		Entry("an option as version", infra+"//root.yaml@--help", "not the name of a tag"),
	)

	It("reports problems inside a policy at its address", func() {
		_, err := loader.Load(ctx, "acme.broken@v1.2.0", fromCommand)
		var d *diag.Error
		Expect(errors.As(err, &d)).To(BeTrue(), "error: %v", err)
		Expect(d.File).To(Equal(infra + "//access/policies/broken.yaml@" + commit))
		Expect(err.Error()).NotTo(ContainSubstring("s3cret"))
	})

	It("reads local files relative to the file that names them", func() {
		dir := GinkgoT().TempDir()
		Expect(os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(policyText("core.http.bearer")), 0o644)).To(Succeed())
		p, err := loader.Load(ctx, "./p.yaml", policy.Address{Path: filepath.Join(dir, "binding.yaml")})
		Expect(err).NotTo(HaveOccurred())
		Expect(p.Address).To(Equal(policy.Address{Path: filepath.Join(dir, "p.yaml")}))
	})

	Context("in a policy of a repository", func() {
		var from policy.Address
		BeforeEach(func() { from = policy.Address{Repository: infra, Commit: commit, Path: "access/crm.yaml"} })

		It("takes local references from the same commit, also after the tag has moved", func() {
			remote.Commit(map[string]string{"shared/base.yaml": policyText("core.http.basic")})
			remote.Git("tag", "--force", "v1.2.0")
			p, err := loader.Load(ctx, "../shared/base.yaml", from)
			Expect(err).NotTo(HaveOccurred())
			Expect(p.Address).To(Equal(policy.Address{Repository: infra, Commit: commit, Path: "shared/base.yaml"}))
			Expect(p.Policy.Extends).To(Equal("core.http.bearer"))
		})

		It("allows std and full addresses", func() {
			for _, ref := range []string{"std.telegram.bot@v1.0.0", std + "//policies/telegram-bot.yaml@policies/v1.0.0"} {
				p, err := loader.Load(ctx, ref, from)
				Expect(err).NotTo(HaveOccurred())
				Expect(p.Address.Repository).To(Equal(std))
			}
		})

		DescribeTable("rejects", func(ref, reason string) {
			_, err := loader.Load(ctx, ref, from)
			Expect(err).To(MatchError(ContainSubstring(reason)))
		},
			Entry("a prefix from the settings", "acme.a.b@v1.2.0", "cannot use the prefix acme"),
			Entry("any other prefix", "other.x@v1.2.0", "cannot use the prefix other"),
			Entry("a path out of the repository", "../../x.yaml", "leaves the repository"),
			Entry("a path out and back in", "../../infra/root.yaml", "leaves the repository"),
			Entry("the parent of the repository", "../..", "leaves the repository"),
			Entry("a missing file", "./no.yaml", "has no file access/no.yaml"),
		)

		It("cannot leave through a symbolic link", func() {
			Expect(os.Symlink("../../../..", filepath.Join(remote.Dir, "access", "up"))).To(Succeed())
			from.Commit = remote.Commit(nil)
			_, err := loader.Load(ctx, "./up/x.yaml", from)
			Expect(err).To(MatchError(ContainSubstring("symbolic link")))
		})
	})

	It("reads templates by full address", func() {
		name, text, err := loader.Template(ctx, infra+"//x.tmpl@v1.2.0")
		Expect(err).NotTo(HaveOccurred())
		Expect(string(text)).To(Equal("template"))
		Expect(name).To(Equal(infra + "//x.tmpl@" + commit))
	})

	DescribeTable("reports a source in the settings", func(text, reason string) {
		_, err := source.NewLoader(&git.Store{}, "", config(map[string]string{"acme": text}))
		Expect(err).To(MatchError(And(HavePrefix("config.yaml: sources.acme: "), ContainSubstring(reason))))
	},
		Entry("an option", "--upload-pack=x/y//policies", "host and a path"),
		Entry("a transport", "ext::sh/x//policies", "without https://"),
		Entry("a folder outside", "github.com/acme/infra//../x", "must be a path in the repository"),
	)
})
