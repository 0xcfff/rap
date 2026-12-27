package sopscompat_test

import (
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/sopsfile"
)

var _ = Describe("What SOPS cannot represent", func() {
	refuses := func(plain, reason string) {
		GinkgoHelper()
		_, err := sopsfile.Encrypt([]byte(plain), []string{ordinary().public})
		Expect(err).To(HaveOccurred(), failure("rap seals what SOPS cannot represent", []byte(plain)))
		Expect(err).To(MatchError(ContainSubstring(reason)))
		Expect(err.Error()).NotTo(ContainSubstring("made-up"), "the error quotes the file")
	}

	DescribeTable("is refused by rap as by sops", func(plain, reason string) {
		_, err := ordinary().sopsEncrypt([]byte(plain))
		Expect(err).To(HaveOccurred(), failure("sops encrypts this now; rap could too", []byte(plain)))
		refuses(plain, reason)
	},
		Entry("an integer between 63 and 64 bits", "a: 9223372036854775808\n", "a value that SOPS does not support"),
		Entry("the largest one, in a list", "a: [18446744073709551615]\n", "a value that SOPS does not support"),
		Entry("the same, hexadecimal", "a: { b: 0xFFFFFFFFFFFFFFFF }\n", "a value that SOPS does not support"),
		Entry("an integer as the name of a field", "1: made-up\n", "a name that is not a text"),
		Entry("a float as the name of a field", "a: { 1.5: made-up }\n", "a name that is not a text"),
		Entry("a bool as the name of a field", "a: [{ true: made-up }]\n", "a name that is not a text"),
		Entry("null as the name of a field", "a: { ~: made-up }\n", "a name that is not a text"),
		Entry("a date as the name of a field", "a: { 2026-01-01: made-up }\n", "a name that is not a text"),
		Entry("a list as the name of a field", "a: { [made-up]: x }\n", "a name that is not a text"),
		Entry("a field twice", "a: { made-up: 1, made-up: 2 }\n", "the same name twice"),
		Entry("a field twice at the top", "made-up: 1\nb: 1\nmade-up: 2\n", "the same name twice"),
		Entry("a secret twice", "secretValue: made-up\nsecretValue: made-up\n", "the same name twice"),
		Entry("the field sops at the top", "a: made-up\nsops: { a: b }\n", "a field sops already"),
		Entry("a list as the document", "- made-up\n", "not a YAML map"),
		Entry("a text as the document", "made-up\n", "not a YAML map"),
		Entry("broken YAML", "a: [made-up\n", "not a YAML map"),
		Entry("a character that YAML forbids", "a: made-up \x01\n", "not a YAML map"),
		Entry("invalid UTF-8", "a: made-up \xff\n", "not a YAML map"),
		Entry("half a surrogate pair", `a: "made-up \ud800"`+"\n", "not a YAML map"),
		Entry("a merge key without a map", "a: { <<: made-up }\n", "a name that is not a text"),
	)

	DescribeTable("rap is stricter than sops and refuses too", func(plain, reason string) {
		_, err := ordinary().sopsEncrypt([]byte(plain))
		Expect(err).NotTo(HaveOccurred(), failure("sops refuses this too; move the entry", []byte(plain)))
		refuses(plain, reason)
	},
		Entry("a number as a secret", "secretValue: 12345\n", "a secret is not a text"),
		Entry("a bool as a secret", "secretValue: true\n", "a secret is not a text"),
		Entry("null as a secret", "secretValue: null\n", "a secret is not a text"),
		Entry("a date as a secret", "secretValue: 2026-01-01\n", "a secret is not a text"),
		Entry("bytes as a secret", "secretValue: !!binary aGVsbG8=\n", "a secret is not a text"),
		Entry("a list as a secret", "secretValue: [made-up]\n", "a secret is not a text"),
		Entry("a map as a secret", "secretValue: { a: made-up }\n", "a secret is not a text"),
		Entry("an alias", "a: &x made-up\nb: *x\n", "aliases"),
		Entry("an alias to a map", "a: &x { b: made-up }\nb: *x\n", "aliases"),
		Entry("a merge key", "a: &x { b: made-up }\nc: { <<: { d: 1 } }\n", "a name that is not a text"),
		Entry("a second document", "a: made-up\n---\nb: made-up\n", "more than one YAML document"),
	)

	It("is refused with several recipients too, before anything is written", func() {
		_, err := sopsfile.Encrypt([]byte("a: 1\n"), []string{ordinary().public, strings.ToUpper(ordinary().public)})
		Expect(err).To(MatchError(ContainSubstring("not a public age key")))
	})
})
