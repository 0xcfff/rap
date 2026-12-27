package sopsfile_test

import (
	"strings"

	"filippo.io/age"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/sopsfile"
)

// The specs of package rap cover the whole way of a profile. These cover the
// rules that a profile cannot reach there, or not alone.

// ordinary and hybrid make a key pair of each kind that is supported.
func ordinary() (public, private string) {
	GinkgoHelper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // the usual kind of age key; the deprecation only recommends the newer hybrid kind
	Expect(err).NotTo(HaveOccurred())
	return id.Recipient().String(), id.String()
}

func hybrid() (public, private string) {
	GinkgoHelper()
	id, err := age.GenerateHybridIdentity()
	Expect(err).NotTo(HaveOccurred())
	return id.Recipient().String(), id.String()
}

const (
	start = "apiVersion: rap/v1\nkind: ResourceAccessProfile\nbindings:\n"
	plain = start + `  - id: a
    resolvedFrom: core.http.bearer
    policy: core.http.bearer
    parameters:
      hosts:
        - a.example.com
    secrets:
      - name: token
        secretValue: "s3cret"
`
)

func encrypt(recipients ...string) string {
	GinkgoHelper()
	data, err := sopsfile.Encrypt([]byte(plain), recipients)
	Expect(err).NotTo(HaveOccurred())
	return string(data)
}

// decrypt opens a file with a private key. sealed is the file whose field
// "sops" is used, as data may be too broken to read.
func decrypt(data, sealed, private string) (string, error) {
	GinkgoHelper()
	p, err := document.ReadProfile("p", []byte(sealed))
	Expect(err).NotTo(HaveOccurred())
	keys, err := sopsfile.ReadPrivateKeys([]byte(private))
	Expect(err).NotTo(HaveOccurred())
	opened, err := sopsfile.Decrypt([]byte(data), p.Sealed, keys)
	return string(opened), err
}

var _ = Describe("a recipient", func() {
	DescribeTable("can have a key of each kind, also together", func(kinds ...func() (string, string)) {
		var public, private []string
		for _, kind := range kinds {
			recipient, key := kind()
			Expect(sopsfile.CheckRecipient(recipient)).To(Succeed())
			public, private = append(public, recipient), append(private, key)
		}
		sealed := encrypt(public...)
		Expect(sealed).NotTo(ContainSubstring("s3cret"))
		for _, key := range private {
			Expect(decrypt(sealed, sealed, key)).To(Equal(plain))
		}
	},
		Entry("ordinary", ordinary),
		Entry("hybrid", hybrid),
		Entry("both", ordinary, hybrid),
	)

	DescribeTable("is refused, without its text in the error", func(recipient string) {
		err := sopsfile.CheckRecipient(recipient)
		Expect(err).To(MatchError(HavePrefix("not a public age key")))
		Expect(err.Error()).NotTo(ContainSubstring("s3cret"))
		_, err = sopsfile.Encrypt([]byte(plain), []string{recipient})
		Expect(err).To(MatchError(HavePrefix("not a public age key")))
	},
		Entry("nothing", ""),
		Entry("a private key", "AGE-SECRET-KEY-1s3cret"),
		Entry("an SSH key", "ssh-ed25519 s3cret"),
		Entry("an age plugin", "age1yubikey1s3cret"),
		Entry("a broken ordinary key", "age1s3cret"),
		Entry("a broken hybrid key", "age1pq1s3cret"),
	)

	It("is required", func() {
		_, err := sopsfile.Encrypt([]byte(plain), nil)
		Expect(err).To(MatchError("no recipient"))
	})
})

var _ = Describe("a sealed file", func() {
	var sealed, private string
	BeforeEach(func() {
		var public string
		public, private = ordinary()
		sealed = encrypt(public)
	})

	It("is not opened with the key of somebody else", func() {
		for _, kind := range []func() (string, string){ordinary, hybrid} {
			_, other := kind()
			_, err := decrypt(sealed, sealed, other)
			Expect(err).To(MatchError("cannot be opened with this private key: it is sealed for others"))
		}
	})

	DescribeTable("is not opened after a change", func(old, new, reason string) {
		Expect(sealed).To(ContainSubstring(old))
		_, err := decrypt(strings.Replace(sealed, old, new, 1), sealed, private)
		Expect(err).To(MatchError(ContainSubstring(reason)))
		Expect(err.Error()).NotTo(ContainSubstring("example.com"))
	},
		Entry("of a readable value", "a.example.com", "b.example.com", "was changed after it was sealed"),
		Entry("of an encrypted value", "ENC[AES256_GCM,data:", "ENC[AES256_GCM,data:AAAA", "was changed after it was sealed"),
		Entry("of the type of a secret, which the checksum leaves out", "type:str]", "type:int]", "was changed after it was sealed"),
		Entry("to an alias, which SOPS does not have", "- a.example.com", "- &a a.example.com\n        - *a", "aliases are not possible"),
		Entry("to something else than a map", start, "- ", "not a YAML map"),
	)
})

// internal/sopscompat proves the format with the sops program. These hold
// without it.
var _ = Describe("a document", func() {
	DescribeTable("is refused if SOPS or nobody could read all of it", func(text, reason string) {
		public, _ := ordinary()
		_, err := sopsfile.Encrypt([]byte(text), []string{public})
		Expect(err).To(MatchError(ContainSubstring(reason)))
		Expect(err.Error()).NotTo(ContainSubstring("s3cret"))
	},
		Entry("a name that is a number", "a: { 1: s3cret }\n", "a name that is not a text"),
		Entry("a name twice", "a: { s3cret: 1, s3cret: 2 }\n", "the same name twice"),
		Entry("a second document", "a: s3cret\n---\nb: 1\n", "more than one YAML document"),
		Entry("a field sops", "a: s3cret\nsops: {}\n", "a field sops already"),
		Entry("a secret in the metadata of a profile", start+"  - id: a\nmetadata: { a: [{ secretValue: s3cret }] }\n", "metadata.a[0].secretValue of the profile: a field called secretValue outside the secrets of a binding"),
		Entry("a secret beside the secrets of a binding", start+"  - secretValue: s3cret\n", "bindings[0].secretValue of the profile: a field called secretValue outside the secrets of a binding"),
	)

	It("keeps folded texts, which package yaml would change", func() {
		public, _ := ordinary()
		text := start + "  - id: >\n      a\n        b\n\n      c\n    secrets: []\n"
		sealed, err := sopsfile.Encrypt([]byte(text), []string{public})
		Expect(err).NotTo(HaveOccurred())
		Expect(string(sealed)).To(ContainSubstring(`"a\n  b\n\nc\n"`))
	})

	It("is not opened without a version, like sops", func() {
		public, private := ordinary()
		sealed := encrypt(public)
		_, err := decrypt(strings.Replace(sealed, "version: 3", "version: x", 1), sealed, private)
		Expect(err).To(MatchError("the field sops has no valid version"))
	})
})
