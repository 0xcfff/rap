package cli_test

import (
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/gittest"
)

var _ = Describe("the cache folder", func() {
	const policy = "github.com/acme/infra//crm.yaml@v1.0.0"
	var flag, variable, settings, usual string

	BeforeEach(func() {
		server := gittest.NewServer()
		server.Setenv()
		remote := server.Repository("github.com/acme/infra")
		remote.Commit(map[string]string{"crm.yaml": telegramPolicy, "x.tmpl": "x"})
		remote.Git("tag", "v1.0.0")
		write(map[string]string{"b.yaml": bindingHead + "id: t\npolicy: " + policy + "\nparameters: { token: env://T }\n"})
		dir := GinkgoT().TempDir()
		flag, variable, settings = "in-flag", filepath.Join(dir, "variable"), filepath.Join(dir, "settings")
		usual = filepath.Join(os.Getenv("XDG_CACHE_HOME"), "rap")
	})
	used := func(folder string) {
		GinkgoHelper()
		for _, f := range []string{flag, variable, settings, usual} {
			if f == folder {
				Expect(filepath.Join(f, "repositories")).To(BeADirectory())
			} else {
				Expect(f).NotTo(BeAnExistingFile())
			}
		}
		Expect(os.RemoveAll(folder)).To(Succeed())
	}

	It("is that of the flag, the variable, the user's own settings or the usual one, in this order", func() {
		succeed("validate", policy)
		used(usual)
		own := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "rap", "config.yaml")
		Expect(os.MkdirAll(filepath.Dir(own), 0o755)).To(Succeed())
		Expect(os.WriteFile(own, []byte(configHead+"cacheDir: "+settings+"\n"), 0o644)).To(Succeed())
		succeed("validate", policy)
		used(settings)
		GinkgoT().Setenv("RAP_CACHE_DIR", variable)
		succeed("validate", policy)
		used(variable)
		succeed("validate", policy, "--cache-dir", flag)
		used(flag)
	})

	DescribeTable("can be given to", func(args ...string) {
		GinkgoT().Setenv("T", "made-up")
		code, _, _ := run(append(args, "--cache-dir", flag)...)
		Expect(code).To(Equal(0))
		used(flag)
	},
		Entry("show", "show", policy),
		Entry("fetch", "fetch", policy),
		Entry("render", "render", "--bindings", "b.yaml", "--template", "github.com/acme/infra//x.tmpl@v1.0.0"),
		Entry("seal", "seal", "--bindings", "b.yaml", "-r", "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"),
	)

	It("cannot come from the settings of a repository", func() {
		Expect(os.Mkdir(".rap", 0o755)).To(Succeed())
		Expect(os.WriteFile(".rap/config.yaml", []byte(configHead+"cacheDir: "+settings+"\n"), 0o644)).To(Succeed())
		Expect(fail(1, "validate", policy)).To(ContainSubstring(".rap/config.yaml:3: cacheDir: is possible only in your own settings file, not in one that can be part of a repository; use --cache-dir\n"))
		Expect(fail(1, "validate", policy, "--config", ".rap/config.yaml")).To(ContainSubstring("cacheDir: is possible only"))
	})

	It("is not relative in the variable, and not empty in the flag", func() {
		GinkgoT().Setenv("RAP_CACHE_DIR", "cache")
		Expect(fail(2, "validate", policy)).To(ContainSubstring("RAP_CACHE_DIR must be an absolute path"))
		Expect(fail(2, "validate", policy, "--cache-dir", "")).To(ContainSubstring("must not be empty"))
	})
})
