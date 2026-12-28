package sopscompat_test

import (
	"fmt"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/document"
)

// block writes a document in the style of profiles: no flow collections.
func block(text string) string {
	GinkgoHelper()
	var doc yaml.Node
	Expect(yaml.Unmarshal([]byte(text), &doc)).To(Succeed(), text)
	var clear func(n *yaml.Node)
	clear = func(n *yaml.Node) {
		n.Style &^= yaml.FlowStyle
		for _, c := range n.Content {
			clear(c)
		}
	}
	clear(&doc)
	data, err := document.WriteYAML(&doc)
	Expect(err).NotTo(HaveOccurred())
	return string(data)
}

// named is a part of a document, with what a failure calls it.
type named struct{ name, text string }

// levels are the places where a map can be. Its content replaces the @.
var levels = []named{
	{"at the top", `{@}`},
	{"in a map", `{a: {@}}`},
	{"in a list", `{a: [{@}]}`},
	{"in a list in a list", `{a: [[{@}], [[{@}]]]}`},
	{"in lists in maps in lists", `{a: [{b: [{c: x}, {@}]}, {b: [{@}, {@}]}]}`},
	{"at several levels at once", `{@, a: {@, b: [{@}, x, {@, c: {@}}]}, z: {@}}`},
	{"deep", strings.Repeat(`{a: [`, 40) + `{@}` + strings.Repeat(`]}`, 40)},
	{"with readable values before and after", `{first: 1, a: [x, {@}, y], last: true}`},
	{"beside empty maps and lists", `{e: {}, f: [], a: [{}, [], {@}, [], {}], g: {}, h: []}`},
}

var contents = []named{
	{"nothing", ``},
	{"no encrypted element", `note: readable`},
	{"one encrypted element", `secretValue: made-up`},
	{"one between readable ones", `before: 1, secretValue: made-up, after: null`},
	{"one after readable ones", `before: [1, x], secretValue: made-up`},
	{"many encrypted elements", `s: {secretValue: made-up-1}, t: [{secretValue: made-up-2}, {secretValue: made-up-3}], secretValue: made-up-4`},
	{"the same secret twice", `s: {secretValue: made-up}, t: [{secretValue: made-up}, {secretValue: made-up}]`},
	{"an empty secret", `before: x, secretValue: "", after: x`},
	{"an empty secret among others", `s: [{secretValue: made-up}, {secretValue: ""}, {secretValue: made-up}]`},
	{"fields that resemble it", `secretvalue: a, SecretValue: b, secretValues: c, asecretValue: d, "secretValue ": e, "secretValue\n": f, " secretValue": g, secret_value: h, secretValue_unencrypted: i, "a.secretValue": j, "a:secretValue": k`},
	{"the name as a value", `s: secretValue, t: [secretValue]`},
}

var _ = Describe("The format: elements", func() {
	for _, level := range levels {
		for _, content := range contents {
			text := content.text
			doc := strings.ReplaceAll(level.text, "@", text)
			if text == "" {
				doc = strings.ReplaceAll(strings.ReplaceAll(level.text, "@, ", ""), "@", "")
			}
			It(content.name+" "+level.name, func() {
				seals(block(doc))
			})
		}
	}

	for _, content := range contents[1:] {
		It(content.name+" in flow style", func() {
			seals(strings.ReplaceAll(levels[5].text, "@", content.text))
		})
	}

	It("a document with 2000 secrets", func() {
		var b strings.Builder
		b.WriteString("a:\n")
		for i := range 2000 {
			fmt.Fprintf(&b, "  - n: %d\n    secretValue: made-up-%d\n", i, i)
		}
		seals(b.String())
	})

	It("keeps the order of fields", func() {
		sealed := seals(block(`{z: 1, a: 2, m: {y: a, secretValue: made-up, b: c}, "10": x, "9": y}`))
		var order []any
		for _, f := range readYAML(sealed) {
			order = append(order, f.name)
		}
		Expect(order).To(Equal([]any{"z", "a", "m", "10", "9", "sops"}))
	})

	It("the field sops below the top is a normal one", func() {
		seals(block(`{a: {sops: {mac: x}, secretValue: made-up}, b: [{sops: y}]}`))
	})
})

// Every text is tried as a secret, as a readable value and as the name of a
// field above, beside and below a secret.
var texts = []named{
	{"plain", "made-up"},
	{"one character", "a"},
	{"the place of a token in a path", "/bot<token>/*"},
	{"a space", " "},
	{"several spaces", "   "},
	{"spaces around", "  a  "},
	{"a tab", "\t"},
	{"a tab first", "\ta"},
	{"a tab last", "a\t"},
	{"a tab inside", "a\tb"},
	{"a line break", "\n"},
	{"several line breaks", "\n\n\n"},
	{"two lines", "a\nb"},
	{"a line break last", "a\nb\n"},
	{"line breaks last", "a\nb\n\n\n"},
	{"line breaks first", "\n\na\nb"},
	{"an empty line inside", "a\n\n\nb"},
	{"several lines, a tab first", "\ta\nb"},
	{"several lines, a tab in a later one", "a\n\tb\n"},
	{"several lines, spaces first", "  a\nb"},
	{"several lines, spaces in a later one", "a\n  b\n    c\nd"},
	{"several lines, spaces at the ends", "a \nb  \n"},
	{"several lines, the last one of spaces", "a\n  "},
	{"several lines, a # first", "# a\nb"},
	{"several lines like a key", "-----BEGIN MADE UP KEY-----\nAAAA/BBBB+CCCC=\n-----END MADE UP KEY-----\n"},
	{"several lines like JSON", "{\n  \"a\": [1, 2],\n\t\"b\": null\n}\n"},
	{"carriage return", "\r"},
	{"carriage return inside", "a\rb"},
	{"Windows line breaks", "a\r\nb\r\n"},
	{"NUL", "\x00"},
	{"NUL inside", "a\x00b"},
	{"control characters", "\x01\x02\a\b\v\f\x1b\x1f"},
	{"delete", "a\x7fb"},
	{"C1 control characters", "\u0080\u009f"},
	{"NEL", "a\u0085b"},
	{"NEL alone", "\u0085"},
	{"line separator", "a\u2028b\u2029c"},
	{"line separator and line break", "a\u2028\nb"},
	{"byte order mark first", "\ufeffa"},
	{"byte order mark inside", "a\ufeffb"},
	{"no-break and wide spaces", "\u00a0a\u3000"},
	{"zero width and direction", "a\u200b\u200e\u202eb"},
	{"accents, composed and not", "\u00e9 e\u0301"},
	{"other scripts", "\u0441\u0435\u043a\u0440\u0435\u0442 \u79d8\u5bc6 \u0633\u0631"},
	{"emoji", "\U0001f600\U0001f468\u200d\U0001f469"},
	{"emoji in several lines", "\U0001f600\n\U0001f600"},
	{"noncharacters", "\ufffe\uffff\U0010ffff"},
	{"replacement character", "\ufffd"},
	{"null", "null"},
	{"tilde", "~"},
	{"true", "true"},
	{"True", "True"},
	{"yes", "yes"},
	{"off", "off"},
	{"integer", "42"},
	{"negative integer", "-1"},
	{"leading zero", "0123"},
	{"hexadecimal", "0x1F"},
	{"octal", "0o17"},
	{"binary", "0b11"},
	{"digits with underscores", "1_000"},
	{"sexagesimal", "12:30:45"},
	{"float", "1.50"},
	{"exponent", "1e3"},
	{"infinity", ".inf"},
	{"not a number", ".nan"},
	{"date", "2026-01-01"},
	{"time", "2026-01-01T10:00:00Z"},
	{"base64", "aGVsbG8="},
	{"merge key", "<<"},
	{"equals sign", "="},
	{"dash", "-"},
	{"question mark", "? a"},
	{"list", "- a"},
	{"map", "a: b"},
	{"flow list", "[a, b]"},
	{"flow map", "{a: b}"},
	{"open brackets", "[{"},
	{"comment", "a # b"},
	{"comment alone", "# a"},
	{"anchor", "&a b"},
	{"alias", "*a"},
	{"tag", "!!int 1"},
	{"literal block", "|"},
	{"folded block", ">-"},
	{"directive", "%YAML 1.2"},
	{"reserved characters", "@a `b"},
	{"document start", "---"},
	{"document end", "...\n---\n"},
	{"single quote", "'"},
	{"double quote", `"`},
	{"both quotes", `'"`},
	{"backslashes", `\ \n \\ \u0041`},
	{"backslash last", `a\`},
	{"colon last", "a:"},
	{"colons", ":a::b:"},
	{"dots", "a.b..c."},
	{"index", "a[0]"},
	{"HTML", "<a href='x'>&amp;</a>"},
	{"template", "{{ .token }}"},
	{"sealed text", "ENC[AES256_GCM,data:AAAA,iv:AAAA,tag:AAAA,type:str]"},
	{"start of sealed text", "ENC["},
	{"name of the field", "secretValue"},
	{"name of the metadata", "sops"},
	{"suffix that SOPS knows", "a_unencrypted"},
	{"129 characters", strings.Repeat("a", 129)}, // no longer a simple key for YAML
	{"1100 characters", strings.Repeat("a b ", 275)},
	{"long line in several", strings.Repeat("a", 2000) + "\n" + strings.Repeat("b ", 1000)},
}

var _ = Describe("The format: a text", func() {
	for _, t := range texts {
		quoted := strconv.QuoteToASCII(t.text) // also valid in YAML
		It("of the kind "+t.name+", as a secret", func() {
			seals(block(`{secretValue: ` + quoted + `, a: {secretValue: ` + quoted + `}, b: [{n: 1, secretValue: ` + quoted + `, z: 1}]}`))
		})
		It("of the kind "+t.name+", as a readable value", func() {
			seals(block(`{x: ` + quoted + `, b: {x: ` + quoted + `}, c: [` + quoted + `, [` + quoted + `], {x: ` + quoted + `, secretValue: made-up, y: ` + quoted + `}], z: ` + quoted + `}`))
		})
		It("of the kind "+t.name+", as the name of a field", func() {
			top := quoted
			if t.text == document.SopsField { // not possible at the top
				top = "x"
			}
			if t.text == document.SecretField {
				seals(block(`{secretValue: made-up, a: [{secretValue: made-up}]}`))
				return
			}
			// The question mark allows a name of any length.
			seals(block(`{? ` + top + ` : {secretValue: made-up}, m: {? ` + quoted + ` : [{secretValue: made-up, ? ` + quoted + ` : x}]}, n: {? ` + quoted + ` : {? ` + quoted + ` : {secretValue: made-up}}}}`))
		})
	}

	// sops changes such names when it writes its own file, see page. They are not
	// in texts, which would give other random files for every seed.
	for _, text := range []string{"\n#", "\n\n#", "\n\n# a", "\n #", "\n\n#\nb", "  #\n"} {
		quoted := strconv.QuoteToASCII(text)
		for _, level := range levels {
			It("like a comment after line breaks: "+quoted+" "+level.name, func() {
				for _, content := range []string{
					`? ` + quoted + ` : x`, // the first name in a map is written in another way
					`? ` + quoted + ` : {secretValue: made-up}, secretValue: made-up`,
					`secretValue: ` + quoted + `, ? ` + quoted + ` : [` + quoted + `, x]`,
					`x: ` + quoted + `, secretValue: made-up, y: [` + quoted + `, [` + quoted + `]]`,
				} {
					seals(block(strings.ReplaceAll(level.text, "@", content)))
				}
			})
		}
	}

	It("with a line separator at the very end of the file", func() {
		for _, end := range []string{`\u2028`, `\u2029`, `\u0085`, `\n\u2028`} {
			seals(`secretValue: "made\nup` + end + "\"\n")
			seals(`x: "made\nup` + end + "\"\n")
		}
	})

	It("of 1 MiB", func() {
		seals(`{a: x, secretValue: "` + strings.Repeat("made-up ", 1<<17) + `", b: "` + strings.Repeat("readable ", 1<<16) + `"}`)
	})

	It("with every character of Unicode's first plane", func() {
		var b strings.Builder
		var chunk []rune
		flush := func() {
			q := strconv.QuoteToASCII(string(chunk))
			fmt.Fprintf(&b, "- {n: %s, %s: x, secretValue: %s}\n", q, q, q)
			chunk = nil
		}
		b.WriteString("a:\n")
		for r := rune(0); r <= 0xffff; r++ {
			if r >= 0xd800 && r < 0xe000 { // no characters
				continue
			}
			if chunk = append(chunk, r); len(chunk) == 64 {
				flush()
			}
		}
		flush()
		seals(block(b.String()))
	})
})

// Values as they are spelled in YAML.
var values = []named{
	{"null", "null"}, {"tilde", "~"}, {"nothing", ""}, {"Null", "Null"}, {"tagged null", `!!null ""`},
	{"true", "true"}, {"True", "True"}, {"TRUE", "TRUE"}, {"false", "false"}, {"FALSE", "FALSE"}, {"tagged bool", `!!bool "true"`},
	{"yes, a text", "yes"}, {"off, a text", "off"},
	{"zero", "0"}, {"negative zero", "-0"}, {"plus", "+7"}, {"negative", "-7"},
	{"underscores", "1_000_000"}, {"hexadecimal", "0x1F"}, {"octal", "0o17"}, {"old octal", "0123"}, {"binary", "0b1010"}, {"negative hexadecimal", "-0x1F"},
	{"more than 53 bits", "9007199254740993"}, {"largest integer", "9223372036854775807"}, {"smallest integer", "-9223372036854775808"},
	{"more than 64 bits", "18446744073709551616"}, {"40 digits", "1234567890123456789012345678901234567890"}, {"below 64 bits", "-9223372036854775809"},
	{"tagged int", `!!int "7"`},
	{"float", "1.5"}, {"whole float", "1.0"}, {"negative zero float", "-0.0"}, {"trailing zeros", "1.500"}, {"no leading digit", ".5"}, {"no trailing digit", "5."},
	{"exponent", "1e3"}, {"exponent with sign", "1.5E+3"}, {"negative exponent", "1e-7"}, {"large exponent", "1e21"}, {"digits of a double", "0.1234567890123456789"},
	{"one third", "0.3333333333333333"}, {"largest double", "1.7976931348623157e308"}, {"smallest double", "5e-324"}, {"too large for a double", "1e999"}, {"float with underscores", "1_000.5"},
	{"tagged float", `!!float 1`},
	{"infinity", ".inf"}, {"plus infinity", "+.Inf"}, {"negative infinity", "-.INF"}, {"not a number", ".nan"}, {"NaN", ".NaN"},
	{"date", "2026-01-01"}, {"date with short parts", "2026-1-1"}, {"time", "2026-01-01T10:00:00Z"}, {"lower-case time", "2026-01-01t10:00:00z"}, {"time with zone", "2026-01-01T10:00:00+02:00"},
	{"time with spaces", "2026-01-01 10:00:00"}, {"time with fraction", "2026-01-01T10:00:00.123456789Z"}, {"year 1", "0001-01-01"}, {"year 9999", "9999-12-31T23:59:59.999Z"},
	{"tagged time", `!!timestamp "2026-01-01"`}, {"not a date", "2026-13-45"},
	{"bytes", "!!binary aGVsbG8="}, {"bytes that are no text", "!!binary /w=="}, {"no bytes", `!!binary ""`},
	{"tagged text", "!!str 123"}, {"single quotes", "'it''s'"}, {"escapes", `"\x41\u00e9\t\\\_\e"`}, {"own tag", "!own text"},
	{"empty map", "{}"}, {"empty list", "[]"}, {"list of nulls", "[null, ~, null]"}, {"map of empty things", `{a: {}, b: [], c: "", d: null}`},
}

var _ = Describe("The format: a value", func() {
	for _, v := range values {
		It("of the kind "+v.name, func() {
			// Alone first, so that no other value can hide a wrong checksum.
			seals(`x: ` + v.text + "\n")
			seals(block(`{x: ` + v.text + `, secretValue: made-up, a: {x: ` + v.text + `}, b: [{x: ` + v.text + `, secretValue: made-up, y: ` + v.text + `}, [{x: ` + v.text + `}]], z: ` + v.text + `}`))
		})
	}

	DescribeTable("in a list", func(text string) {
		seals("a:\n  - " + text + "\n  - x\n  - secretValue: made-up\n  - " + text + "\n")
	},
		Entry("null", "null"), Entry("bool", "true"), Entry("integer", "42"), Entry("float", "1.0"),
		Entry("time", "2026-01-01"), Entry("empty text", `""`), Entry("bytes", "!!binary aGVsbG8="), Entry("empty list", "[]"),
	)

	DescribeTable("in YAML block style", func(style string) {
		for _, body := range []string{"a\nb\n", "a\n\n\nb\n\n\n", "  a\nb\n", "a\n  b\n", "a\n\tb\n", "# a\nb\n", "a b\nc\n\nd\n"} {
			indent := "\n    " + strings.TrimRight(strings.ReplaceAll(body, "\n", "\n    "), " ")
			seals("a:\n  secretValue: " + style + indent + "  x: " + style + indent + "z: 1\n")
		}
	},
		Entry("literal", "|2"), Entry("literal, stripped", "|2-"), Entry("literal, kept", "|2+"),
		Entry("folded", ">2"), Entry("folded, stripped", ">2-"), Entry("folded, kept", ">2+"),
	)

	It("over several lines without a block style", func() {
		seals("a: one\n  two\n\n  three\nsecretValue: \"one\n  two \\\n  three\"\nb: 'x\n\n  y'\n")
	})

	It("with comments, also of the form of encrypted ones", func() {
		seals(`# first
# ENC[AES256_GCM,data:AAAA,iv:AAAA,tag:AAAA,type:comment]
a: 1 # behind

# before a secret
secretValue: made-up # behind a secret
# between
b: # behind a name
  # above an item
  - x # behind an item
  # above a map
  - secretValue: made-up
    # last in a map
  # last in a list
# last
`)
	})

	It("in a file with Windows line breaks, a byte order mark and a document start", func() {
		seals("\ufeff---\r\na: x\r\nsecretValue: made-up\r\nb: |\r\n  c\r\n  d\r\n")
	})
})
