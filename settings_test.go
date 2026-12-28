package rap_test

import (
	"context"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
)

var _ = Describe("Settings", func() {
	// A resolver that answers with the name of its script's folder.
	const (
		answer  = "#!/bin/sh\necho \"${0%/*}\"\n"
		useX    = bindingHead + "id: extra\npolicy: core.render.secrets\nparameters: { key: 'x://a' }\n"
		defineX = configHead + "resolvers: { x: { command: ./answer.sh } }\n"
	)
	var global, root string

	// answered resolves b.yaml in the current folder and returns which settings
	// have defined x, as the folder of the script, relative to root.
	answered := func(o rap.Options) string {
		GinkgoHelper()
		var warnings []string
		o.Warn = func(message string) { warnings = append(warnings, message) }
		e, err := rap.New(o)
		Expect(err).NotTo(HaveOccurred())
		got, err := resolve(e, rap.ReadSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		value := values(got[0])["key"].(string)
		if value == "x://a" {
			Expect(warnings).To(ConsistOf(ContainSubstring("no resolver for x:// is in the settings")))
			return "nobody"
		}
		Expect(warnings).To(BeEmpty())
		Expect(e.InputFiles()).To(ContainElement(HaveSuffix(filepath.Base(value) + "/config.yaml")))
		dir, err := filepath.EvalSymlinks(value)
		Expect(err).NotTo(HaveOccurred())
		if dir == global {
			return "global"
		}
		dir, err = filepath.Rel(root, dir)
		Expect(err).NotTo(HaveOccurred())
		return dir
	}

	BeforeEach(func() {
		config, err := filepath.EvalSymlinks(os.Getenv("XDG_CONFIG_HOME"))
		Expect(err).NotTo(HaveOccurred())
		global = filepath.Join(config, "rap")
		write(map[string]string{
			".rap/config.yaml": defineX, ".rap/answer.sh": answer, "b.yaml": useX,
			"repo/b.yaml": useX, "repo/sub/b.yaml": useX, "repo/sub/deep/b.yaml": useX,
		})
		root, err = os.Getwd()
		Expect(err).NotTo(HaveOccurred())
		root, err = filepath.EvalSymlinks(root)
		Expect(err).NotTo(HaveOccurred())
	})
	add := func(name, text string) {
		GinkgoHelper()
		name = filepath.Join(root, name)
		Expect(os.MkdirAll(filepath.Dir(name), 0o755)).To(Succeed())
		Expect(os.WriteFile(name, []byte(text), 0o755)).To(Succeed())
	}
	addGlobal := func(text string) {
		GinkgoHelper()
		Expect(os.MkdirAll(global, 0o755)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(global, "config.yaml"), []byte(text), 0o644)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(global, "answer.sh"), []byte(answer), 0o755)).To(Succeed())
	}

	It("come from the current folder outside a repository, and from no folder above", func() {
		Expect(answered(rap.Options{})).To(Equal(".rap"))
		GinkgoT().Chdir("repo")
		Expect(answered(rap.Options{})).To(Equal("nobody"))
	})

	DescribeTable("come from the nearest .rap in the repository", func(gitFile bool) {
		if gitFile { // as in a work tree
			add("repo/.git", "gitdir: elsewhere\n")
		} else {
			add("repo/.git/HEAD", "ref: refs/heads/main\n")
		}
		GinkgoT().Chdir("repo/sub/deep")
		Expect(answered(rap.Options{})).To(Equal("nobody"), "not from above the root")
		add("repo/.rap/config.yaml", defineX)
		add("repo/.rap/answer.sh", answer)
		Expect(answered(rap.Options{})).To(Equal("repo/.rap"))
		add("repo/sub/.rap/config.yaml", defineX)
		add("repo/sub/.rap/answer.sh", answer)
		Expect(answered(rap.Options{})).To(Equal("repo/sub/.rap"))
	},
		Entry("with a folder .git", false),
		Entry("with a file .git", true),
	)

	It("come from the repository that a link leads to", func() {
		add("repo/.git/HEAD", "")
		add("repo/.rap/config.yaml", defineX)
		add("repo/.rap/answer.sh", answer)
		Expect(os.Symlink("repo/sub", "link")).To(Succeed())
		GinkgoT().Chdir("link")
		Expect(answered(rap.Options{})).To(Equal("repo/.rap"))
	})

	Context("in a folder that is reached through a link", func() {
		BeforeEach(func() {
			add("repo/.git/HEAD", "")
			add("repo/.rap/config.yaml", configHead+"lookupPaths: [../local]\nresolvers: { x: { command: ./answer.sh } }\n")
			add("repo/.rap/answer.sh", answer)
			add("repo/local/p.yaml", policyWith("crm.api"))
			add("else/.rap/answer.sh", "#!/bin/sh\necho /planted\n")
			add("else/local/p.yaml", policyWith("planted"))
			Expect(os.Symlink(filepath.Join(root, "repo/sub"), filepath.Join(root, "else/link"))).To(Succeed())
			GinkgoT().Chdir(filepath.Join(root, "else/link"))
			GinkgoT().Setenv("PWD", filepath.Join(root, "else/link"))
			Expect(os.Getwd()).To(Equal(filepath.Join(root, "else/link")), "PWD is that of a shell")
		})

		It("have their commands in the real folder", func() {
			Expect(answered(rap.Options{})).To(Equal("repo/.rap"))
		})

		It("have their lookup paths and the cache in the real folder", func() {
			for _, paths := range [][]string{nil, {filepath.Join(root, "repo/local")}, {"../local"}} {
				e, err := rap.New(rap.Options{LookupPaths: paths, CacheDir: "../cache"})
				Expect(err).NotTo(HaveOccurred())
				d, err := e.FindPolicy(context.Background(), "crm.api")
				Expect(err).NotTo(HaveOccurred())
				Expect(d.Reference).To(Equal("../local/p.yaml"))
			}
		})
	})

	It("come from the user's folder where the repository says nothing, name by name", func() {
		GinkgoT().Chdir("repo")
		addGlobal(defineX)
		Expect(answered(rap.Options{})).To(Equal("global"))
		add("repo/.rap/config.yaml", configHead+"resolvers: { y: { command: ./answer.sh } }\n")
		Expect(answered(rap.Options{})).To(Equal("global"))
		add("repo/.rap/config.yaml", defineX)
		add("repo/.rap/answer.sh", answer)
		Expect(answered(rap.Options{})).To(Equal("repo/.rap"))
	})

	It("come from ~/.config without XDG_CONFIG_HOME", func() {
		GinkgoT().Chdir("repo")
		for _, unset := range []string{"", "relative"} {
			GinkgoT().Setenv("XDG_CONFIG_HOME", unset)
			GinkgoT().Setenv("HOME", filepath.Join(root, "home"))
			Expect(os.RemoveAll(filepath.Join(root, "home"))).To(Succeed())
			Expect(answered(rap.Options{})).To(Equal("nobody"))
			add("home/.config/rap/config.yaml", defineX)
			add("home/.config/rap/answer.sh", answer)
			Expect(answered(rap.Options{})).To(Equal("home/.config/rap"))
		}
	})

	It("come only from the file that is given", func() {
		addGlobal(configHead + "sources: broken\n")
		add("conf/config.yaml", configHead)
		Expect(answered(rap.Options{ConfigFile: "conf/config.yaml"})).To(Equal("nobody"))
		_, err := rap.New(rap.Options{ConfigFile: "nothing.yaml"})
		expectProblem(err, "nothing.yaml", "", "no such file")
	})

	It("can be missing altogether", func() {
		GinkgoT().Chdir("repo")
		GinkgoT().Setenv("XDG_CONFIG_HOME", os.DevNull)
		Expect(answered(rap.Options{})).To(Equal("nobody"))
	})

	It("report the problems of both files at once", func() {
		add(".rap/config.yaml", configHead+"sources: { acme: 'a@b//s3cret' }\n")
		addGlobal(configHead + "x: 1\n")
		_, err := rap.New(rap.Options{})
		Expect(err).To(MatchError(And(ContainSubstring(".rap/config.yaml:3: sources.acme: "), ContainSubstring("rap/config.yaml:3: x: unknown field"))))
	})

	Context("that miss a name", func() {
		BeforeEach(func() {
			add("repo/.git/HEAD", "")
			GinkgoT().Chdir("repo/sub")
			add("repo/sub/b.yaml", bindingHead+"id: api\npolicy: core.http.bearer\nparameters: { hosts: [a.example.com], token: 's3cret://a' }\n")
			add("repo/sub/prefix.yaml", bindingHead+"id: api\npolicy: acme.crm@v1.0.0\n")
		})

		It("are named with the places where they are looked for", func() {
			places := "looked for in ../.rap/config.yaml and " + os.Getenv("XDG_CONFIG_HOME") + "/rap/config.yaml"
			_, err := resolve(engine(nil), rap.SkipSecrets, "b.yaml")
			expectProblem(err, "b.yaml", "parameters.token", "not the value itself; if it is a pointer, no resolver for it is in the settings, "+places)
			_, err = resolve(engine(nil), rap.SkipSecrets, "prefix.yaml")
			expectProblem(err, "prefix.yaml", "policy", "unknown prefix acme: it is not in sources of the settings, "+places+"; a local file")
		})

		It("are named with the file that is given", func() {
			add("repo/sub/my.yaml", configHead)
			e, err := rap.New(rap.Options{ConfigFile: "my.yaml"})
			Expect(err).NotTo(HaveOccurred())
			_, err = resolve(e, rap.SkipSecrets, "prefix.yaml")
			expectProblem(err, "prefix.yaml", "policy", "looked for in my.yaml;")
		})
	})

	It("are not read from rap.yaml any more, with a warning", func() {
		add("repo/.git/HEAD", "")
		add("repo/sub/rap.yaml", "not: read\n")
		GinkgoT().Chdir("repo/sub")
		var warnings []string
		o := rap.Options{Warn: func(message string) { warnings = append(warnings, message) }}
		_, err := rap.New(o)
		Expect(err).NotTo(HaveOccurred())
		Expect(warnings).To(Equal([]string{"rap.yaml is not read any more: move it to ../.rap/config.yaml; a relative command in it then starts at the folder .rap"}))

		warnings, o.ConfigFile = nil, "my.yaml"
		add("repo/sub/my.yaml", configHead)
		_, err = rap.New(o)
		Expect(err).NotTo(HaveOccurred())
		Expect(warnings).To(BeEmpty())
	})
})
