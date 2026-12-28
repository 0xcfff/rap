package sopscompat_test

import (
	"strconv"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/sopsfile"
)

// A bug of the YAML library that sops uses to write its result, documented in
// page as a known limit. When one of these specs fails, sops may have fixed it:
// then correct the page, and survives.
var _ = Describe("The YAML that sops decrypt writes", func() {
	const (
		right   = "right"
		null    = "null instead of the text"
		changed = "another text"
		broken  = "not valid YAML"
	)
	// read says what a user gets for the secret.
	read := func(output []byte, want string) string {
		var doc struct {
			Bindings []struct {
				Secrets []struct {
					SecretValue *string `yaml:"secretValue"`
				}
			}
		}
		if yaml.Unmarshal(output, &doc) != nil {
			return broken
		}
		switch got := doc.Bindings[0].Secrets[0].SecretValue; {
		case got == nil:
			return null
		case *got != want:
			return changed
		}
		return right
	}

	DescribeTable("for a secret in a profile", func(text, usual, indented string) {
		id := ordinary()
		plain := []byte("bindings:\n  - id: x\n    secrets:\n      - name: a\n        secretValue: " + strconv.QuoteToASCII(text) + "\n      - name: b\n        secretValue: made-up\n")
		sealed, err := sopsfile.Encrypt(plain, []string{id.public})
		Expect(err).NotTo(HaveOccurred())
		id.expectSame(plain, sealed) // the file is right: sops gives the text as JSON

		output, err := id.sopsYAML(sealed)
		Expect(err).NotTo(HaveOccurred())
		Expect(read(output, text)).To(Equal(usual), "%s", output)
		output, err = id.run(sealed, "--indent", "2", "decrypt")
		Expect(err).NotTo(HaveOccurred())
		Expect(read(output, text)).To(Equal(indented), "with --indent 2: %s", output)

		// The proof that rap has no part in it: a file that only sops touched.
		own, err := id.sopsEncrypt(plain)
		Expect(err).NotTo(HaveOccurred())
		output, err = id.sopsYAML(own)
		Expect(err).NotTo(HaveOccurred())
		Expect(read(output, text)).To(Equal(usual), "%s", output)
	},
		Entry("a tab first, two lines", "\tmade\nup", null, null),
		Entry("a tab first, one line with a break", "\tmade-up\n", null, null),
		Entry("a line with only a tab first", "\t\nmade-up", null, null),
		Entry("a space first, two lines", " made\nup", broken, right),
		Entry("spaces first, one line with a break", "  made-up\n", changed, right),
		Entry("spaces first in every line", "  a: made\n  b: up\n", changed, right),
		Entry("a line break first", "\nmade-up", broken, right),
		Entry("a line break first, then spaces", "\n  made-up", changed, right),
		Entry("a line break first, then a tab", "\n\tmade-up", broken, right),
		Entry("a line break first, then a #", "\n#made-up", changed, right),
		// The library puts these in quotes.
		Entry("a tab first, no break", "\tmade-up", right, right),
		Entry("spaces around, no break", "  made-up  ", right, right),
		Entry("a tab first, Windows line breaks", "\tmade\r\nup", right, right),
		Entry("a tab first, a space before the break", "\tmade \nup", right, right),
		Entry("a tab first, an emoji", "\tmade\n\U0001f600", right, right),
		Entry("only line breaks", "\n\n", right, right),
		Entry("a letter first, a tab later", "made\n\tup", right, right),
		Entry("a letter first, spaces later", "made\n  up\n\n", right, right),
	)
})

// The other limits that page names. All are bugs of sops, as above.
var _ = Describe("What sops does wrong with its own files", func() {
	DescribeTable("it cannot open", func(plain string) {
		id := ordinary()
		own, err := id.sopsEncrypt([]byte(plain))
		Expect(err).NotTo(HaveOccurred())
		_, err = id.sopsYAML(own)
		Expect(err).To(HaveOccurred(), "sops opens it now: correct "+page)
		seals(plain) // but it opens the one by rap
	},
		Entry("a negative zero", "a: -0.0\n"),
		Entry("the name <<", "\"<<\": x\n"),
		Entry("several lines with a space first", "a: [\" a\\nb\"]\n"),
	)

	DescribeTable("it opens, but with another name", func(name string) {
		id := ordinary()
		plain := []byte(block("{a: [{? " + strconv.QuoteToASCII(name) + " : x, secretValue: made-up}]}"))
		own, err := id.sopsEncrypt(plain)
		Expect(err).NotTo(HaveOccurred())
		data, err := id.sopsJSON(own)
		Expect(err).NotTo(HaveOccurred())
		Expect(differences(readYAML(plain), readJSON(data))).NotTo(BeEmpty(), "sops keeps the name now: correct "+page)
		seals(string(plain)) // the one by rap keeps it
	},
		Entry("line breaks, then a #", "\n\n#"),
		Entry("a line break, then a # and a text", "\n# made-up"),
		Entry("a line break, a space, then a #", "\n #"),
		Entry("spaces first, a # and a line break", "  #\n"),
		Entry("spaces first and a line break", "  made-up\n"),
	)

	It("writes no infinity as JSON", func() {
		id := ordinary()
		for _, v := range []string{".inf", "-.inf", ".nan"} {
			own, err := id.sopsEncrypt([]byte("a: " + v + "\n"))
			Expect(err).NotTo(HaveOccurred())
			_, err = id.sopsJSON(own)
			Expect(err).To(HaveOccurred(), "sops can do it now: correct "+page)
		}
	})
})
