package sopscompat_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
)

var _ = Describe("Files that sops writes", func() {
	for _, k := range kindsOfFiles {
		It("are opened by rap unseal: "+k.name, func() {
			files, keys, err := k.seal()
			Expect(err).NotTo(HaveOccurred())
			plain, err := unseal(keys[0], files...)
			Expect(err).NotTo(HaveOccurred())
			contents := [][]byte{plain}
			if len(files) > 1 { // its files name each other by their hash
				contents = nil
				for _, f := range files {
					opened, err := keys[0].rapDecrypt(f.Data)
					Expect(err).NotTo(HaveOccurred())
					contents = append(contents, opened)
				}
			}

			var bySops []rap.ProfileFile
			var sopsErr error
			for i, content := range contents {
				if i > 0 {
					hash := func(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }
					old := []byte(hash(files[i-1].Data))
					Expect(bytes.Count(content, old)).To(Equal(1))
					content = bytes.Replace(content, old, []byte(hash(bySops[i-1].Data)), 1)
				}
				sealed, err := keys[0].sopsEncrypt(content)
				if err != nil {
					Fail(failure("sops cannot encrypt what rap decrypted", content, "sops said: "+err.Error()))
				}
				_, err = keys[0].sopsYAML(sealed)
				sopsErr = errors.Join(sopsErr, err)
				bySops = append(bySops, rap.ProfileFile{Name: files[i].Name, Data: sealed})
			}

			again, rapErr := unseal(keys[0], bySops...)
			got := map[[2]bool]reaction{{false, false}: bothOpen, {true, true}: bothRefuse, {false, true}: onlyRapSays, {true, false}: "RAP OPENS WHAT SOPS REFUSES"}[[2]bool{sopsErr != nil, rapErr != nil}]
			if got != k.bySops {
				Fail(failure(fmt.Sprintf("files by sops: wanted %q, got %q", k.bySops, got), bySops[0].Data, "sops said: ", sopsErr, "rap said: ", rapErr))
			}
			if rapErr != nil {
				return // as the case says
			}
			if d := differences(readYAML(plain), readYAML(again)); len(d) > 0 {
				Fail(failure("rap reads other values than sops encrypted", plain, d...))
			}
		})
	}

	It("are opened after sops changed a file by rap", func() {
		files, keys, err := tamperedKind.seal()
		Expect(err).NotTo(HaveOccurred())
		plain, err := unseal(keys[0], files[0])
		Expect(err).NotTo(HaveOccurred())
		want := string(plain)

		rotated, err := keys[0].run(files[0].Data, "rotate")
		Expect(err).NotTo(HaveOccurred())
		other := ordinary()
		shared, err := keys[0].run(rotated, "rotate", "--add-age", other.public)
		Expect(err).NotTo(HaveOccurred())
		for _, c := range []struct {
			data []byte
			key  identity
		}{{rotated, keys[0]}, {shared, keys[0]}, {shared, other}} {
			got, err := unseal(c.key, rap.ProfileFile{Name: "p", Data: c.data})
			if err != nil {
				Fail(failure("rap cannot unseal a file that sops rotated", c.data, "rap said: "+err.Error()))
			}
			Expect(differences(readYAML([]byte(want)), readYAML(got))).To(BeEmpty())
		}
	})
})

// tamperedKind has two of everything that could be exchanged.
var tamperedKind = kindOfFile{metadata: map[string]string{"note": "readable", "date": "2026-01-01"}, steps: []step{{bindings: bindingsHead + `
  - id: api
    policy: core.http.bearer
    parameters: { token: env://TOKEN, hosts: [a.example.com, b.example.com], header: X-Key, prefix: "", require: true }
    metadata: { count: 1, "2026-01-01": day, empty: null }
  - id: files
    policy: core.render.secrets
    parameters: { a: env://KEY, b: env://PASSWORD, c: env://EMPTY, list: [made-up-item, 2] }
`}}}

// replace changes the first match of a pattern.
func replace(pattern, with string) func(string) string {
	re := regexp.MustCompile("(?m)" + pattern)
	return func(s string) string {
		GinkgoHelper()
		at := re.FindStringSubmatchIndex(s)
		Expect(at).NotTo(BeNil(), "no %s in\n%s", pattern, s)
		return s[:at[0]] + string(re.ExpandString(nil, with, s, at)) + s[at[1]:]
	}
}

// swap exchanges the first two matches of a pattern.
func swap(pattern string) func(string) string {
	re := regexp.MustCompile("(?m)" + pattern)
	return func(s string) string {
		GinkgoHelper()
		at := re.FindAllStringIndex(s, 2)
		Expect(at).To(HaveLen(2))
		a, b := at[0], at[1]
		return s[:a[0]] + s[b[0]:b[1]] + s[a[1]:b[0]] + s[a[0]:a[1]] + s[b[1]:]
	}
}

func inSops(line string) func(string) string { return replace(`^sops:\n`, "sops:\n  "+line+"\n") }

const sealedText = `ENC\[AES256_GCM,[^\]]*\]`

var _ = Describe("A changed file", func() {
	const (
		both     = "both refuse it"
		none     = "both accept it"
		stricter = "only rap refuses it"
	)

	DescribeTable("", func(change func(string) string, want string) {
		files, keys, err := tamperedKind.seal()
		Expect(err).NotTo(HaveOccurred())
		data := []byte(change(string(files[0].Data)))
		Expect(data).NotTo(Equal(files[0].Data), "the case changes nothing")

		_, sopsErr := keys[0].sopsYAML(data)
		_, rapErr := unseal(keys[0], rap.ProfileFile{Name: "p", Data: data})
		got := map[[2]bool]string{{true, true}: both, {false, false}: none, {false, true}: stricter, {true, false}: "ONLY SOPS REFUSES IT"}[[2]bool{sopsErr != nil, rapErr != nil}]
		if got != want {
			Fail(failure("wanted: "+want+", got: "+got, data, "sops said: ", sopsErr, "rap said: ", rapErr))
		}
	},
		// What the checksum and the encryption protect.
		Entry("a readable value", replace(`a\.example\.com`, "c.example.com"), both),
		Entry("a readable bool", replace(`require: true`, "require: false"), both),
		Entry("a readable number", replace(`count: 1`, "count: 2"), both),
		Entry("exchanged readable values", swap(`[ab]\.example\.com`), both),
		Entry("exchanged secrets", swap(sealedText), both),
		Entry("a secret in two places", replace(`(`+sealedText+`)([\s\S]*?)`+sealedText, "$1$2$1"), both),
		Entry("the data of a secret", replace(`data:(.)(.)`, "data:$2$1$1"), both),
		Entry("the nonce of a secret", replace(`iv:.{43}=`, "iv:"+strings.Repeat("A", 43)+"="), both),
		Entry("a shorter nonce", replace(`iv:.{43}=`, "iv:AAAA"), both),
		Entry("the tag of a secret", replace(`tag:.{22}==`, "tag:"+strings.Repeat("A", 22)+"=="), both),
		Entry("the type of a secret: int", replace(`(data:[^\]]*)type:str`, "${1}type:int"), both),
		Entry("the type of a secret: bytes, for which sops 3.13.3 crashes", replace(`(data:[^\]]*)type:str`, "${1}type:bytes"), both),
		Entry("the type of a secret: comment", replace(`(data:[^\]]*)type:str`, "${1}type:comment"), both),
		Entry("a secret made readable", replace(sealedText, "made-up"), both),
		Entry("a secret made empty", replace(sealedText, `""`), both),
		Entry("an empty secret filled", replace(`secretValue: ""`, "secretValue: x"), both),
		Entry("a removed item", replace(`^ *- b\.example\.com\n`, ""), both),
		Entry("an added item", replace(`(^ *)- b\.example\.com\n`, "$0$1- c.example.com\n"), both),
		Entry("a removed binding", replace(`(?s)  - id: files.*?sops:`, "sops:"), both),
		Entry("exchanged fields", swap(`^      (header|require): .*$`), both),
		Entry("a field twice", replace(`^    policy: .*\n`, "$0$0"), both),
		Entry("a second document", func(s string) string { return s + "---\na: x\n" }, both),
		Entry("a date without quotes as a name", replace(`"2026-01-01": day`, "2026-01-01: day"), both),
		Entry("a number as a name", replace(`"2026-01-01": day`, "2026: day"), both),
		Entry("the checksum of another file", replace(`mac: .*`, "mac: ENC[AES256_GCM,data:AAAA,iv:"+strings.Repeat("A", 43)+"=,tag:"+strings.Repeat("A", 22)+"==,type:str]"), both),
		Entry("no checksum", replace(`^ *mac: .*\n`, ""), both),
		Entry("an empty checksum", replace(`mac: .*`, `mac: ""`), both),
		Entry("a secret as the checksum", replace(`(?s)(`+sealedText+`)(.*mac: )`+sealedText, "$1$2$1"), both),
		Entry("another time", replace(`lastmodified: .*`, `lastmodified: "2020-01-01T00:00:00Z"`), both),
		Entry("no time", replace(`^ *lastmodified: .*\n`, ""), both),
		Entry("a time that is none", replace(`lastmodified: .*`, `lastmodified: "yesterday"`), both),
		Entry("the encrypted data key", replace(`(BEGIN AGE ENCRYPTED FILE-----\n *)....`, "${1}AAAA"), both),
		Entry("no recipient", replace(`(?s)age:\n.*?END AGE ENCRYPTED FILE-----\n( *recipient: .*\n)?`, "age: []\n"), both),
		Entry("no field sops", replace(`(?s)^sops:.*`, ""), both),
		Entry("sops is a text", replace(`(?s)^sops:.*`, "sops: x\n"), both),
		Entry("no rule for encryption", replace(`^ *encrypted_regex: .*\n`, ""), both),
		Entry("a rule that encrypts more", replace(`encrypted_regex: .*`, "encrypted_regex: .*"), both),
		Entry("a second rule for encryption", inSops("unencrypted_suffix: _x"), both),
		Entry("a checksum of encrypted values only", inSops("mac_only_encrypted: true"), both),
		Entry("no version", replace(`^ *version: .*\n`, ""), both),
		Entry("a version that is none", replace(`version: .*`, "version: 3.1x.3"), both),
		Entry("a version with two parts", replace(`version: .*`, "version: 3.13"), both),
		Entry("cut in the middle", func(s string) string { return s[:len(s)/2] }, both),
		Entry("empty", func(string) string { return "" }, both),

		// rap allows less than SOPS does. Each line is a difference on purpose.
		Entry("another name of a field", replace(`resolvedFrom:`, "resolvedfrom:"), stricter),
		Entry("text after a secret", replace(sealedText, "${0}x"), stricter),
		Entry("a rule with the same effect", replace(`encrypted_regex: .*`, "encrypted_regex: ^secretVal"), stricter),
		Entry("a recipient that is no key", replace(`recipient: .*`, "recipient: age1x"), stricter),
		Entry("a second kind of key", inSops(`pgp: [{ fp: "0123", enc: x, created_at: "2026-01-01T00:00:00Z" }]`), stricter),
		Entry("an own setting", inSops("other: x"), stricter),
		Entry("an alias with the same value", replace(`resolvedFrom: (.*)(\n *)policy: .*`, "resolvedFrom: &x $1${2}policy: *x"), stricter),

		// What SOPS does not protect: the names, the types, the borders of
		// values, everything empty, and most of the field sops.
		Entry("another name in a free map", replace(`note:`, "other:"), none),
		Entry("moved borders between values", replace(`date: "2026-01-01"(\n *)note: readable`, `date: "2026-01-01read"${1}note: able`), none),
		Entry("exchanged fields with the same value", swap(`^    (policy|resolvedFrom): .*$`), none),
		Entry("a number as a text", replace(`count: 1$`, `count: "1"`), none),
		Entry("an added empty value", replace(`note:`, "none: null\n  note:"), none),
		Entry("a removed empty value", replace(`^ *empty: null\n`, ""), none),
		Entry("a comment", replace(`^bindings:`, "# comment\nbindings: # comment"), none),
		Entry("quotes", replace(`note: readable`, `note: "readable"`), none),
		Entry("Windows line breaks", func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }, none),
		Entry("a byte order mark", func(s string) string { return "\ufeff" + s }, none),
		Entry("another version", replace(`version: .*`, "version: 99.0.0"), none),
		Entry("the same time in another form", replace(`(lastmodified: ".*)Z"`, `$1+00:00"`), none),
		Entry("fields that say nothing", inSops("kms: []\n  pgp: []\n  hc_vault: []\n  mac_only_encrypted: false"), none),
	)

	It("at random: rap accepts nothing that sops refuses", func() {
		files, keys, err := tamperedKind.seal()
		Expect(err).NotTo(HaveOccurred())
		file := files[0].Data
		r := rand.New(rand.NewPCG(uint64(GinkgoRandomSeed()), 2))
		accepted := 0
		start := time.Now()
		for range randomCount(100) * 20 {
			data := damage(r, file)
			opened, err := unseal(keys[0], rap.ProfileFile{Name: "p", Data: data})
			if err != nil || bytes.Equal(data, file) {
				continue
			}
			accepted++
			output, err := keys[0].sopsJSON(data)
			if err != nil {
				Fail(failure("rap opens a changed file that sops refuses", data, "sops said: "+err.Error()))
			}
			// rap unseal sorts fields, so compare what both can only read alike.
			got, want := found(readJSON(output), nil), found(readYAML(opened), nil)
			Expect(got).To(HaveLen(len(want)))
			for place := range want {
				if d := differences(want[place], got[place]); len(d) > 0 {
					Fail(failure("rap and sops read a changed file differently", data, d...))
				}
			}
		}
		Expect(accepted).To(BeNumerically(">", 0), "no changed file reached sops: nothing was compared")
		GinkgoWriter.Printf("%d changed files were accepted by both, in %s\n", accepted, time.Since(start))
	})
})

// damage makes one small change at a random place.
func damage(r *rand.Rand, file []byte) []byte {
	lines := bytes.SplitAfter(file, []byte("\n"))
	i, j := r.IntN(len(lines)), r.IntN(len(lines))
	switch r.IntN(7) {
	case 0: // another character
		c := bytes.Clone(file)
		c[r.IntN(len(c))] = byte(' ' + r.IntN(95))
		return c
	case 1: // one character less
		at := r.IntN(len(file))
		return append(bytes.Clone(file[:at]), file[at+1:]...)
	case 2: // one more
		at := r.IntN(len(file))
		return append(append(bytes.Clone(file[:at]), " \n\t\"':#-~&*!|x0"[r.IntN(15)]), file[at:]...)
	case 3:
		lines[i], lines[j] = lines[j], lines[i]
	case 4:
		lines[i] = nil
	case 5:
		lines[i] = append(bytes.Clone(lines[i]), lines[i]...)
	case 6:
		lines[i] = append([]byte("  "), lines[i]...)
	}
	return bytes.Join(lines, nil)
}
