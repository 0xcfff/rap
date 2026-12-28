// Package policies_test checks the std policies. Run it alone with
// "go test ./policies" before a release of them.
package policies_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
	"github.com/0xcfff/rap/internal/gittest"
)

// policyFiles returns the names without .yaml. Everything in this folder that
// is not known is taken for a policy, so that a misnamed one is found.
func policyFiles() []string {
	entries, err := os.ReadDir(".")
	if err != nil {
		panic(err)
	}
	var names []string
	for _, e := range entries {
		if e.Name() != "README.md" && !strings.HasSuffix(e.Name(), ".go") {
			names = append(names, strings.TrimSuffix(e.Name(), ".yaml"))
		}
	}
	return names
}

var _ = Describe("the std policies", func() {
	It("exist", func() { Expect(policyFiles()).NotTo(BeEmpty()) })

	for _, name := range policyFiles() {
		short := "std." + strings.ReplaceAll(name, "-", ".")

		It("resolve with a made-up token, also through a profile: "+short, func() {
			Expect(name).To(MatchRegexp(`^[a-z0-9]+(-[a-z0-9]+)*$`), "a policy file is lowercase words with hyphens and .yaml")
			text, err := os.ReadFile(name + ".yaml")
			Expect(err).NotTo(HaveOccurred())

			// A release with this one policy: only its own file can answer.
			server := gittest.NewServer()
			repository := server.Repository("github.com/0xcfff/rap")
			repository.Commit(map[string]string{"policies/" + name + ".yaml": string(text)})
			repository.Git("tag", "policies/v1.0.0")

			GinkgoT().Chdir(GinkgoT().TempDir())
			engine, err := rap.New(rap.Options{
				CacheDir:  GinkgoT().TempDir(),
				GitEnv:    server.Env(),
				LookupEnv: func(string) (string, bool) { return "made-up-token", true },
			})
			Expect(err).NotTo(HaveOccurred())
			ref := short + "@v1.0.0"
			description, err := engine.Describe(context.Background(), ref, nil)
			Expect(err).NotTo(HaveOccurred())

			Expect(description.ID).To(Equal(short), "the ID is the short name")
			Expect(description.Title).NotTo(BeEmpty())

			binding := "apiVersion: rap/v1\nkind: PolicyBinding\nid: test\npolicy: " + ref + "\nparameters:\n"
			secrets := 0
			for _, v := range description.Open {
				if v.Required {
					binding += "  " + v.Name + ": env://" + v.Name + "\n"
				}
				if v.Secret {
					secrets++
				}
			}
			Expect(secrets).To(BeNumerically(">", 0), "the policy asks for no secret")
			file := filepath.Join(GinkgoT().TempDir(), "binding.yaml")
			Expect(os.WriteFile(file, []byte(binding), 0o644)).To(Succeed())
			bindings, err := engine.LoadBindings([]string{file})
			Expect(err).NotTo(HaveOccurred())
			resolved, err := engine.Resolve(context.Background(), bindings, rap.ReadSecrets)
			Expect(err).NotTo(HaveOccurred())
			Expect(resolved).To(HaveLen(1))
			for _, p := range resolved[0].Parameters {
				if p.Secret {
					Expect(p.Value).To(Equal("made-up-token"))
				}
			}

			By("sending it in a profile")
			id, err := age.GenerateX25519Identity() //nolint:staticcheck // the usual kind of age key; the deprecation only recommends the newer hybrid kind
			Expect(err).NotTo(HaveOccurred())
			keyFile := filepath.Join(GinkgoT().TempDir(), "key.txt")
			Expect(os.WriteFile(keyFile, []byte(id.String()+"\n"), 0o600)).To(Succeed())
			sealed, err := engine.Seal(context.Background(), bindings, rap.SealOptions{Recipients: []string{id.Recipient().String()}})
			Expect(err).NotTo(HaveOccurred())
			Expect(string(sealed)).NotTo(ContainSubstring("made-up-token"))
			opened, err := rap.Unseal(context.Background(), []rap.ProfileFile{{Name: "sealed", Data: sealed}}, rap.UnsealOptions{PrivateKeyFile: keyFile})
			Expect(err).NotTo(HaveOccurred())
			received, err := rap.ResolveProfile(context.Background(), rap.ProfileFile{Name: "opened", Data: opened}, rap.ReadSecrets)
			Expect(err).NotTo(HaveOccurred())
			Expect(received).To(HaveLen(1))
			Expect(received[0].ResolvedFrom).To(Equal(ref))
			Expect(received[0].Parameters).To(Equal(resolved[0].Parameters))
		})
	}
})
