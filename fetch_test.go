package rap_test

import (
	"context"
	"os"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
	"github.com/0xcfff/rap/internal/gittest"
)

// The closest check to the first release of the std policies: the current
// state of this repository with the tag that the user will push.
var _ = Describe("the std policies of this repository", func() {
	It("resolve by tag and by commit", func() {
		server := gittest.NewServer()
		repository := server.Repository("github.com/0xcfff/rap")
		commit := repository.CommitTree(".")
		repository.Git("tag", "policies/v0.1.0")

		write(map[string]string{"b.yaml": bindingsHead +
			"  - { id: telegram, policy: std.telegram.bot@v0.1.0, parameters: { token: env://T } }\n" +
			"  - { id: again, policy: std.telegram.bot@" + commit + ", parameters: { token: env://T } }\n"})
		options := rap.Options{
			CacheDir:  "cache", // relative to the current folder
			GitEnv:    server.Env(),
			LookupEnv: func(string) (string, bool) { return "made-up-token", true },
		}
		e, err := rap.New(options)
		Expect(err).NotTo(HaveOccurred())
		bindings, err := resolve(e, rap.ReadSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		Expect(bindings).To(HaveLen(2))
		Expect(bindings[0].Policy).To(Equal("core.http.token"))
		Expect(values(bindings[0])).To(And(
			HaveKeyWithValue("token", "made-up-token"),
			HaveKeyWithValue("rules", ConsistOf(HaveKeyWithValue("host", "api.telegram.org"))),
		))
		Expect(values(bindings[1])["rules"]).To(Equal(values(bindings[0])["rules"]))
		Expect(filepath.Join("cache", "repositories")).To(BeADirectory())

		Expect(os.RemoveAll(server.Root)).To(Succeed())
		options.Offline = true
		e, err = rap.New(options)
		Expect(err).NotTo(HaveOccurred())
		_, err = resolve(e, rap.ReadSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		_, err = e.Fetch(context.Background(), nil, []string{"b.yaml"}, nil)
		Expect(err).To(MatchError(ContainSubstring("Options.Offline")))
	})

	It("are not waited for longer than the options say", func() {
		write(map[string]string{"hang.sh": "#!/bin/sh\nsleep 60\n"})
		script, err := filepath.Abs("hang.sh")
		Expect(err).NotTo(HaveOccurred())
		e, err := rap.New(rap.Options{CacheDir: "cache", DownloadTimeout: 300 * time.Millisecond, GitEnv: []string{
			"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=1", "GIT_ALLOW_PROTOCOL=ext",
			"GIT_CONFIG_KEY_0=url.ext::" + script + " .insteadOf", "GIT_CONFIG_VALUE_0=https://",
		}})
		Expect(err).NotTo(HaveOccurred())
		_, err = e.Describe(context.Background(), "std.telegram.bot@v0.1.0", nil)
		expectProblem(err, "std.telegram.bot@v0.1.0", "", "the download of github.com/0xcfff/rap@policies/v0.1.0 was stopped, as it took longer than 300ms")
	})
})
