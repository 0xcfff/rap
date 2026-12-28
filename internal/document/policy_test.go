package document_test

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// secret stands for a secret that a user put into a file by mistake.
const secret = "s3cr3t-value"

// expectProblems compares the problems in err, one per line, with want.
func expectProblems(err error, want ...string) {
	GinkgoHelper()
	Expect(err).To(HaveOccurred())
	Expect(err.Error()).NotTo(ContainSubstring(secret), "the error shows the secret")
	Expect(strings.Split(err.Error(), "\n")).To(Equal(want))
	var d *diag.Error
	Expect(errors.As(err, &d)).To(BeTrue(), "%T is not a *diag.Error", err)
}

const (
	noID       = "apiVersion: rap/v1\nkind: ResourceAccessPolicy\n"
	policyHead = noID + "id: crm\n"
)

var _ = Describe("ReadPolicy", func() {
	Context("with a complete policy", func() {
		var p *document.Policy

		BeforeEach(func() {
			var err error
			p, err = document.ReadPolicy("p.yaml", []byte(policyHead+`extends: core.http.token
vars:
  bot: {}
  retries: { type: number, default: 3 }
  key: { type: string, secret: true }
  nothing: { default: null }
  methods:
    default: [GET, "{{ .bot }}"]
parameters:
  token: '{{ var "token" }}'
  ratio: 1.5
  require: false
  since: 2026-01-02
  answer: yes
  rules:
    - host: api.telegram.org
      in: [{ path: true }]
`))
			Expect(err).NotTo(HaveOccurred())
		})

		It("reads the reference to the parent", func() {
			Expect(p.Extends).To(Equal("core.http.token"))
		})

		It("reads the variables", func() {
			Expect(p.Vars).To(Equal(map[string]document.Var{
				"bot":     {},
				"retries": {Type: document.Number, Default: 3, HasDefault: true},
				"key":     {Type: document.String, Secret: true},
				"nothing": {HasDefault: true},
				"methods": {Default: []any{"GET", "{{ .bot }}"}, HasDefault: true},
			}))
		})

		It("reads the parameters as plain values", func() {
			Expect(p.Parameters).To(Equal(map[string]any{
				"token":   `{{ var "token" }}`,
				"ratio":   1.5,
				"require": false,
				"since":   "2026-01-02",
				"answer":  "yes",
				"rules": []any{map[string]any{
					"host": "api.telegram.org",
					"in":   []any{map[string]any{"path": true}},
				}},
			}))
		})

		DescribeTable("knows the position of a field",
			func(field, want string) {
				Expect(p.Source.Errorf(field, "bad")).To(MatchError(want))
			},
			Entry("extends", "extends", "p.yaml:4: extends: bad"),
			Entry("vars.methods.default", "vars.methods.default", "p.yaml:11: vars.methods.default: bad"),
			Entry("parameters.rules", "parameters.rules", "p.yaml:18: parameters.rules: bad"),
			Entry("parameters.rules[0].host", "parameters.rules[0].host", "p.yaml:19: parameters.rules[0].host: bad"),
			Entry("parameters.missing", "parameters.missing", "p.yaml:12: parameters.missing: bad"),
		)
	})

	Context("with problems in the file", func() {
		const ext = policyHead + "extends: core.http.token\n"
		DescribeTable("reports them and returns no policy",
			func(in string, want ...string) {
				p, err := document.ReadPolicy("p.yaml", []byte(in))
				expectProblems(err, want...)
				Expect(p).To(BeNil(), "a policy is returned with the error")
			},
			Entry("empty", "", "p.yaml: is empty"),
			Entry("only comments", "# nothing\n---\n# here\n", "p.yaml: is empty"),
			Entry("not a map", secret, "p.yaml:1: must be a map"),
			Entry("no header", "extends: core.http.token\n", "p.yaml:1: apiVersion: is required", "p.yaml:1: kind: is required"),
			Entry("other version", "apiVersion: rap/v2\nkind: ResourceAccessPolicy\nnew: 1\n", "p.yaml:1: apiVersion: must be rap/v1"),
			Entry("version type", "apiVersion: 1\nkind: ResourceAccessPolicy\n", "p.yaml:1: apiVersion: must be rap/v1"),
			Entry("other kind", "apiVersion: rap/v1\nkind: PolicyBinding\n", "p.yaml:2: kind: must be ResourceAccessPolicy"),
			Entry("built-in kind", "apiVersion: rap/v1\nkind: RenderSecretsPolicy\n", "p.yaml:2: kind: must be ResourceAccessPolicy"),
			Entry("two policies", ext+"---\n"+ext, "p.yaml:6: holds more than one document; a policy file holds exactly one policy"),
			Entry("no extends", policyHead, "p.yaml:1: extends: is required"),
			Entry("no ID", noID+"extends: x\n", "p.yaml:1: id: is required"),
			Entry("null ID", noID+"id:\nextends: x\n", "p.yaml:3: id: is required"),
			Entry("ID type", noID+"id: ["+secret+"]\nextends: x\n", "p.yaml:3: id: must be a string"),
			Entry("reserved ID", noID+"id: core.http.mine\nextends: x\n", "p.yaml:3: id: must not start with core., which is reserved for the built-in policies"),
			Entry("null title", ext+"title:\n", "p.yaml:5: title: must not be empty; leave it out instead"),
			Entry("empty title", ext+"title: ' '\n", "p.yaml:5: title: must not be empty; leave it out instead"),
			Entry("title type", ext+"title: 1\n", "p.yaml:5: title: must be a string"),
			Entry("title of two lines", ext+"title: \"a\\nb\"\n", "p.yaml:5: title: must be a single line of printable text"),
			Entry("title that controls a terminal", ext+"title: \"a\\e[2J\"\n", "p.yaml:5: title: must be a single line of printable text"),
			Entry("long title", ext+"title: "+strings.Repeat("é", 101)+"\n", "p.yaml:5: title: must have at most 100 characters"),
			Entry("title with an expression", ext+"title: 'For {{ .id }}'\n", "p.yaml:5: title: must not contain an expression"),
			Entry("null extends", policyHead+"extends:\n", "p.yaml:4: extends: is required"),
			Entry("empty extends", policyHead+"extends: ''\n", "p.yaml:4: extends: is required"),
			Entry("extends type", policyHead+"extends: ["+secret+"]\n", "p.yaml:4: extends: must be a string"),
			Entry("unknown field", ext+"name: x\n", "p.yaml:5: name: unknown field"),
			Entry("odd field", ext+"'"+secret+" x': 1\n", "p.yaml:5: has a field with a wrong name"),
			Entry("odd var", ext+"vars: { '"+secret+" x': {} }\n", "p.yaml:5: vars: has a field with a wrong name"),
			Entry("several", policyHead+"b: 1\na: 1\n", "p.yaml:1: extends: is required", "p.yaml:4: b: unknown field", "p.yaml:5: a: unknown field"),
			Entry("duplicate", ext+"extends: core.http.bearer\n", "p.yaml:5: extends: is given twice"),
			Entry("deep duplicate", ext+"parameters:\n  rules:\n    - host: a\n      host: "+secret+"\n", "p.yaml:8: parameters.rules[0].host: is given twice"),
			Entry("quoted twice", ext+"parameters: { a: 1, 'a': 2 }\n", "p.yaml:5: parameters.a: is given twice"),
			Entry("parameters type", ext+"parameters: "+secret+"\n", "p.yaml:5: parameters: must be a map"),
			Entry("vars type", ext+"vars: [a]\n", "p.yaml:5: vars: must be a map"),
			Entry("var is no map", ext+"vars: { a: "+secret+" }\n", "p.yaml:5: vars.a: must be a map"),
			Entry("var field", ext+"vars:\n  a:\n    required: true\n", "p.yaml:7: vars.a.required: unknown field"),
			Entry("var type", ext+"vars: { a: { type: int } }\n", "p.yaml:5: vars.a.type: must be string, number, boolean, list or object"),
			Entry("var type null", ext+"vars: { a: { type: } }\n", "p.yaml:5: vars.a.type: must be string, number, boolean, list or object"),
			Entry("var secret", ext+"vars: { a: { secret: 'yes' } }\n", "p.yaml:5: vars.a.secret: must be true or false"),
			Entry("var secret null", ext+"vars: { a: { secret: } }\n", "p.yaml:5: vars.a.secret: must be true or false"),
			Entry("var id", ext+"vars: { id: {} }\n", "p.yaml:5: vars.id: is reserved for the binding's ID"),
			Entry("var name", ext+"vars: { my-key: {} }\n", "p.yaml:5: vars.my-key: must be a name of letters, digits and underscores that does not start with a digit"),
			Entry("key type", ext+"parameters:\n  1: x\n", "p.yaml:6: parameters: has a key that is not a string; put it in quotes"),
			Entry("expression key", ext+"parameters:\n  token: {{ .token }}\n", "p.yaml:6: parameters.token: has a key that is not a string; put expressions in quotes"),
			Entry("missing space", ext+"vars: { a: {default:"+secret+"} }\n", "p.yaml:5: vars.a: has a key without a value; a space may be missing after a colon"),
			Entry("merge key", ext+"vars: &v {}\nparameters:\n  <<: *v\n", "p.yaml:7: parameters: merge keys (<<) are not supported"),
			Entry("custom tag", ext+"parameters: { a: !x "+secret+" }\n", "p.yaml:5: parameters.a: has an unsupported YAML tag"),
			Entry("binary", ext+"parameters: { a: !!binary aGk= }\n", "p.yaml:5: parameters.a: has an unsupported YAML tag"),
			Entry("map tag", ext+"parameters: { a: !!set {} }\n", "p.yaml:5: parameters.a: has an unsupported YAML tag"),
			Entry("wrong tag", ext+"parameters: { a: !!int "+secret+" }\n", "p.yaml:5: parameters.a: does not match its YAML tag"),
			Entry("large number", ext+"parameters: { a: 123456789012345678901234567890 }\n", "p.yaml:5: parameters.a: is too large for a number; put text in quotes"),
			Entry("many digits", ext+"parameters: { a: 0.1234567890123456789 }\n", "p.yaml:5: parameters.a: has too many digits for a number, so it would change; put text in quotes"),
			Entry("large unsigned", ext+"parameters: { a: 18446744073709551615 }\n", "p.yaml:5: parameters.a: is too large for a number; put text in quotes"),
		)
	})

	DescribeTable("accepts as ID", func(id string) {
		p, err := document.ReadPolicy("p.yaml", []byte(noID+"extends: x\nid: "+id+"\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(p.ID).To(Equal(id))
		Expect(p.Title).To(BeEmpty())
	}, Entry(nil, "a"), Entry(nil, "crm.readonly"), Entry(nil, "std.telegram.bot"), Entry(nil, "a-1.b2-"), Entry(nil, "corex.a"), Entry(nil, "my.core.a"))

	DescribeTable("refuses as ID", func(id string) {
		_, err := document.ReadPolicy("p.yaml", []byte(noID+"extends: x\nid: '"+id+"'\n"))
		expectProblems(err, "p.yaml:4: id: must be one or more parts joined by dots, each of lowercase letters, digits and hyphens, starting with a letter")
	}, Entry(nil, "A"), Entry(nil, "a..b"), Entry(nil, ".a"), Entry(nil, "a."), Entry(nil, "a.1"), Entry(nil, "1a"), Entry(nil, "-a"), Entry(nil, "a_b"), Entry(nil, "a b"), Entry(nil, "a/b"), Entry(nil, "é"))

	It("reads a title of 100 characters as it is", func() {
		title := "Ünïtled: # '\"" + strings.Repeat("é", 100-13)
		p, err := document.ReadPolicy("p.yaml", []byte(policyHead+"extends: x\ntitle: "+strconv.Quote(title)+"\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(p.Title).To(Equal(title))
	})

	Describe("the default of a typed variable", func() {
		read := func(typ, value string) error {
			_, err := document.ReadPolicy("p.yaml", []byte(policyHead+"extends: x\nvars: { a: { type: "+typ+", default: "+value+" } }\n"))
			return err
		}
		values := []struct{ typ, value string }{
			{"boolean", "true"}, {"list", "[a]"}, {"number", "1.5"}, {"object", "{ a: b }"}, {"string", "text"},
		}
		for _, v := range values {
			for _, of := range values {
				if v.typ == of.typ {
					It(fmt.Sprintf("may be a %s for type %s", of.typ, v.typ), func() {
						Expect(read(v.typ, of.value)).To(Succeed())
					})
					continue
				}
				It(fmt.Sprintf("must not be a %s for type %s", of.typ, v.typ), func() {
					expectProblems(read(v.typ, of.value), "p.yaml:5: vars.a.default: does not match type "+v.typ)
				})
			}
			// What an expression gives is known only later.
			It("may be an expression for type "+v.typ, func() {
				Expect(read(v.typ, "'{{ .b }}'")).To(Succeed())
			})
		}
	})

	It("skips empty documents", func() {
		_, err := document.ReadPolicy("p.yaml", []byte("---\n# a comment\n---\n"+policyHead+"extends: x\n---\n"))
		Expect(err).NotTo(HaveOccurred())
	})

	It("names the line near invalid YAML", func() {
		_, err := document.ReadPolicy("p.yaml", []byte(policyHead+"extends: x\nvars: a: b\n"))
		expectProblems(err, "p.yaml: not valid YAML, near line 5")
	})

	It("follows aliases and keeps the position of the field that uses them", func() {
		p, err := document.ReadPolicy("p.yaml", []byte(policyHead+`extends: x
parameters:
  read: &hosts [a, b]
  write: *hosts
`))
		Expect(err).NotTo(HaveOccurred())
		Expect(p.Parameters).To(HaveKeyWithValue("write", []any{"a", "b"}))
		Expect(p.Source.Errorf("parameters.write", "bad")).To(MatchError("p.yaml:7: parameters.write: bad"))
	})
})

var _ = Describe("A number that is not in plain decimal form", func() {
	const reason = "is a number that is not in plain decimal form, so it would change; put it in quotes to keep it as text"
	notations := []string{"0755", "08", "-012", "00", "01.5", "0x1F", "-0x1f", "0o17", "0b11", "1_000", "1_000.5", ".inf", "-.INF", ".nan", "!!int 0755", "!!float 0x10"}

	It("is refused in every kind of file", func() {
		for _, n := range notations {
			_, err := document.ReadPolicy("p.yaml", []byte(policyHead+"extends: x\nparameters: { a: [{ b: "+n+" }] }\n"))
			expectProblems(err, "p.yaml:5: parameters.a[0].b: "+reason)
			_, err = document.ReadPolicy("p.yaml", []byte(policyHead+"extends: x\nvars: { a: { default: "+n+" } }\n"))
			expectProblems(err, "p.yaml:5: vars.a.default: "+reason)
			_, err = document.ReadValues("v.yaml", []byte("metadata: { a: "+n+" }\n"))
			expectProblems(err, "v.yaml:1: metadata.a: "+reason)
			write(map[string]string{"b.yaml": bindingHead + "id: a\npolicy: x\nparameters: { metadata: { a: " + n + " } }\n"})
			_, err = document.LoadBindings([]string{"b.yaml"}, nil)
			expectProblems(err, "b.yaml:5: parameters.metadata.a: "+reason)
			_, err = document.ReadProfile("p", []byte("apiVersion: rap/v1\nkind: ResourceAccessProfile\nbindings:\n  - { id: a, policy: core.x, resolvedFrom: x, parameters: { n: "+n+" } }\n"))
			expectProblems(err, "p:4: bindings[0].parameters.n: "+reason)
			_, err = document.ReadProfile("p", []byte("apiVersion: rap/v1\nkind: ResourceAccessProfile\nbindings:\n  - { id: a, policy: core.x, resolvedFrom: x, secrets: [{ name: n, encoding: yaml, secretValue: '"+n+"' }] }\n"))
			expectProblems(err, "p:4: bindings[0].secrets[0].secretValue: is not valid YAML")
		}
	})

	It("is refused in metadata too, except hexadecimal, infinite and not a number, which the SOPS suite has there", func() {
		for _, n := range notations {
			write(map[string]string{"b.yaml": "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n  - { id: a, policy: x, metadata: { a: [" + n + "] } }\n"})
			_, err := document.LoadBindings([]string{"b.yaml"}, nil)
			switch n {
			case "0x1F", "-0x1f", ".inf", "-.INF", ".nan":
				Expect(err).NotTo(HaveOccurred(), n)
			default:
				expectProblems(err, "b.yaml:4: bindings[0].metadata.a[0]: "+reason)
			}
		}
	})

	It("is a text in quotes, and every decimal form is a number", func() {
		v, err := document.ReadValues("v.yaml", []byte("a: ['0755', 0, -0, 10, +5, 0.5, .5, 5., 1e3, 1.50, -1.5E-3]\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(v.Data["a"]).To(Equal([]any{"0755", 0, 0, 10, 5, 0.5, .5, 5.0, 1000.0, 1.5, -0.0015}))
	})
})

var _ = Describe("PolicyIDs", func() {
	const head = "apiVersion: rap/v1\nkind: ResourceAccessPolicy\n"
	DescribeTable("reads no more than the IDs of policies", func(in string, want ...string) {
		Expect(document.PolicyIDs("f.yaml", []byte(in))).To(Equal(want))
	},
		Entry("a broken policy", head+"id: a.b\nwrong: 1\n", "a.b"),
		Entry("an invalid ID", head+"id: A b\n", "A b"),
		Entry("two policies", head+"id: a\n---\n"+head+"id: b\n", "a", "b"),
		Entry("another version of the format", "apiVersion: rap/v9\nkind: ResourceAccessPolicy\nid: a\n", "a"),
		Entry("a mistake in the kind", "apiVersion: rap/v1\nkind: Policy\nid: a\n", "a"),
		Entry("an escape", head+"id: \"a\\x2eb\"\n", "a.b"),
	)
	DescribeTable("finds none in other files", func(in string) {
		Expect(document.PolicyIDs("f.yaml", []byte(in))).To(BeEmpty())
	},
		Entry("a binding", "apiVersion: rap/v1\nkind: PolicyBinding\nid: a\n"),
		Entry("a file of another program", "id: a\n"),
		Entry("a policy without an ID", head),
	)
	It("says that it cannot tell", func() {
		_, err := document.PolicyIDs("f.yaml", []byte("id: a\nid: "+secret+"\n"))
		expectProblems(err, "f.yaml:2: id: is given twice")
	})
})

// What the functions that read one file have in common.
var _ = Describe("Reading any file", func() {
	for _, reader := range []struct {
		name string
		read func(string, []byte) error
	}{
		{"ReadPolicy", func(n string, d []byte) error { _, err := document.ReadPolicy(n, d); return err }},
		{"ReadConfig", func(n string, d []byte) error { _, err := document.ReadConfig(n, d); return err }},
		{"ReadValues", func(n string, d []byte) error { _, err := document.ReadValues(n, d); return err }},
	} {
		Context("with "+reader.name, func() {
			DescribeTable("hides the content of invalid YAML",
				func(in string) {
					err := reader.read("f.yaml", []byte(in))
					Expect(err).To(HaveOccurred())
					Expect(err.Error()).NotTo(ContainSubstring(secret))
					Expect(err.Error()).To(HavePrefix("f.yaml: not valid YAML"))
				},
				Entry("open double quote", "token: \""+secret+"\n"),
				Entry("colon in a value", "token: "+secret+": x\n"),
				Entry("unknown alias", "token: *"+secret+"\n"),
				Entry("open list", "token: ["+secret+"\n"),
				Entry("text after a quote", "token: '"+secret+"' "+secret+"\n"),
				Entry("tab", "token: "+secret+"\n\tother: "+secret+"\n"),
				Entry("open tag", "token: !<"+secret+"\n"),
				Entry("unknown directive", "%"+secret+"\n---\na: b\n"),
				Entry("unknown escape", "token: \"\\q"+secret+"\"\n"),
				Entry("invalid UTF-8", "token: "+secret+"\xff\n"),
			)

			DescribeTable("rejects a file that grows too large",
				func(in func() string) {
					err := reader.read("f.yaml", []byte(in()))
					Expect(err).To(MatchError(ContainSubstring("too large")))
				},
				Entry("alias bomb", aliasBomb),
				Entry("long text", func() string {
					return "a: &a " + strings.Repeat("x", 1<<20) + "\nb: [" + strings.Repeat("*a, ", 1000) + "]\n"
				}),
				Entry("cycle", func() string { return "a: &a [*a]\n" }),
				Entry("map cycle", func() string { return "a: &a { b: *a }\n" }),
				Entry("deep lists", func() string {
					return "a: " + strings.Repeat("[", 9000) + strings.Repeat("]", 9000) + "\n"
				}),
			)
		})
	}
})

// aliasBomb returns a small file in which each list holds the one before twice.
func aliasBomb() string {
	var bomb strings.Builder
	bomb.WriteString("a0: &a0 [x, x]\n")
	for i := range 60 {
		fmt.Fprintf(&bomb, "a%d: &a%d [*a%d, *a%d]\n", i+1, i+1, i, i)
	}
	return bomb.String()
}
