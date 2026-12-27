package sopsfile_test

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/sopsfile"
)

var _ = Describe("Files with random values", func() {
	It("mean the same to the sops program, in both directions", func() {
		if _, err := exec.LookPath("sops"); err != nil {
			if os.Getenv("RAP_REQUIRE_SOPS") != "" {
				Fail("sops is missing")
			}
			Skip("sops is missing")
		}
		id, err := age.GenerateHybridIdentity()
		Expect(err).NotTo(HaveOccurred())
		keyFile := filepath.Join(GinkgoT().TempDir(), "key.txt")
		Expect(os.WriteFile(keyFile, []byte(id.String()+"\n"), 0o600)).To(Succeed())
		keys, err := sopsfile.ReadPrivateKeys([]byte(id.String()))
		Expect(err).NotTo(HaveOccurred())
		run := func(in []byte, args ...string) []byte {
			GinkgoHelper()
			cmd := exec.Command("sops", append([]string{"--config", os.DevNull}, args...)...)
			cmd.Args = append(cmd.Args, "--input-type", "yaml", "--output-type", "json", "--filename-override", "p.yaml") // sops writes some texts as broken YAML
			cmd.Env = append(os.Environ(), "SOPS_AGE_KEY_FILE="+keyFile)
			cmd.Stdin = strings.NewReader(string(in))
			out, err := cmd.Output()
			Expect(err).NotTo(HaveOccurred(), "%s", in)
			return out
		}
		read := func(data []byte) (v any) {
			GinkgoHelper()
			Expect(yaml.Unmarshal(data, &v)).To(Succeed())
			return v
		}
		r := rand.New(rand.NewPCG(uint64(GinkgoRandomSeed()), 1))
		letters := []rune("ab:#-'\"\\ \t\n\r{}[],&*!|>%@`0159.é\u2028\U0001f600~=")
		text := func() string {
			var b strings.Builder
			for range r.IntN(40) {
				b.WriteRune(letters[r.IntN(len(letters))])
			}
			return b.String()
		}
		readable := []any{nil, true, false, 0, -7, 1.5, 1e21, 0.000001, "true", "0123", "2026-01-01", "null", ""}
		for range 40 {
			var secrets, values []any
			for range r.IntN(4) + 1 {
				secrets = append(secrets, map[string]any{"name": text(), document.SecretField: text()})
				values = append(values, text(), readable[r.IntN(len(readable))], map[string]any{"k:" + text(): []any{text()}})
			}
			plain, err := json.Marshal(map[string]any{"values": values, "bindings": secrets})
			Expect(err).NotTo(HaveOccurred())

			ours, err := sopsfile.Encrypt(plain, []string{id.Recipient().String()})
			Expect(err).NotTo(HaveOccurred())
			Expect(read(run(ours, "decrypt"))).To(Equal(read(plain)), "%s", plain)

			theirs := run(plain, "encrypt", "--age", id.Recipient().String(), "--encrypted-regex", document.EncryptedRegex)
			var file struct {
				Sops struct {
					Age          []struct{ Recipient, Enc string }
					MAC          string `yaml:"mac"`
					LastModified string `yaml:"lastmodified"`
				}
			}
			Expect(yaml.Unmarshal(theirs, &file)).To(Succeed())
			sealed := sealedFrom(file.Sops.Age[0].Recipient, file.Sops.Age[0].Enc, file.Sops.MAC, file.Sops.LastModified)
			back, err := sopsfile.Decrypt(theirs, sealed, keys)
			Expect(err).NotTo(HaveOccurred(), "%s", plain)
			Expect(read(back)).To(Equal(read(plain)))
		}
	})
})

func sealedFrom(recipient, enc, mac, modified string) *document.Sealed {
	GinkgoHelper()
	t, err := time.Parse(time.RFC3339, modified)
	Expect(err).NotTo(HaveOccurred())
	return &document.Sealed{Recipients: []document.Recipient{{Key: recipient, EncryptedKey: enc}}, MAC: mac, LastModified: t}
}
