package document_test

import (
	"errors"
	"fmt"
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

const policyHead = "apiVersion: rap/v1\nkind: ResourceAccessPolicy\n"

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
			Entry("extends", "extends", "p.yaml:3: extends: bad"),
			Entry("vars.methods.default", "vars.methods.default", "p.yaml:10: vars.methods.default: bad"),
			Entry("parameters.rules", "parameters.rules", "p.yaml:17: parameters.rules: bad"),
			Entry("parameters.rules[0].host", "parameters.rules[0].host", "p.yaml:18: parameters.rules[0].host: bad"),
			Entry("parameters.missing", "parameters.missing", "p.yaml:11: parameters.missing: bad"),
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
			Entry("two policies", ext+"---\n"+ext, "p.yaml:5: holds more than one document; a policy file holds exactly one policy"),
			Entry("no extends", policyHead, "p.yaml:1: extends: is required"),
			Entry("null extends", policyHead+"extends:\n", "p.yaml:3: extends: is required"),
			Entry("empty extends", policyHead+"extends: ''\n", "p.yaml:3: extends: is required"),
			Entry("extends type", policyHead+"extends: ["+secret+"]\n", "p.yaml:3: extends: must be a string"),
			Entry("unknown field", ext+"name: x\n", "p.yaml:4: name: unknown field"),
			Entry("odd field", ext+"'"+secret+" x': 1\n", "p.yaml:4: has a field with a wrong name"),
			Entry("odd var", ext+"vars: { '"+secret+" x': {} }\n", "p.yaml:4: vars: has a field with a wrong name"),
			Entry("several", policyHead+"b: 1\na: 1\n", "p.yaml:1: extends: is required", "p.yaml:3: b: unknown field", "p.yaml:4: a: unknown field"),
			Entry("duplicate", ext+"extends: core.http.bearer\n", "p.yaml:4: extends: is given twice"),
			Entry("deep duplicate", ext+"parameters:\n  rules:\n    - host: a\n      host: "+secret+"\n", "p.yaml:7: parameters.rules[0].host: is given twice"),
			Entry("quoted twice", ext+"parameters: { a: 1, 'a': 2 }\n", "p.yaml:4: parameters.a: is given twice"),
			Entry("parameters type", ext+"parameters: "+secret+"\n", "p.yaml:4: parameters: must be a map"),
			Entry("vars type", ext+"vars: [a]\n", "p.yaml:4: vars: must be a map"),
			Entry("var is no map", ext+"vars: { a: "+secret+" }\n", "p.yaml:4: vars.a: must be a map"),
			Entry("var field", ext+"vars:\n  a:\n    required: true\n", "p.yaml:6: vars.a.required: unknown field"),
			Entry("var type", ext+"vars: { a: { type: int } }\n", "p.yaml:4: vars.a.type: must be string, number, boolean, list or object"),
			Entry("var type null", ext+"vars: { a: { type: } }\n", "p.yaml:4: vars.a.type: must be string, number, boolean, list or object"),
			Entry("var secret", ext+"vars: { a: { secret: 'yes' } }\n", "p.yaml:4: vars.a.secret: must be true or false"),
			Entry("var secret null", ext+"vars: { a: { secret: } }\n", "p.yaml:4: vars.a.secret: must be true or false"),
			Entry("var id", ext+"vars: { id: {} }\n", "p.yaml:4: vars.id: is reserved for the binding's ID"),
			Entry("var name", ext+"vars: { my-key: {} }\n", "p.yaml:4: vars.my-key: must be a name of letters, digits and underscores that does not start with a digit"),
			Entry("key type", ext+"parameters:\n  1: x\n", "p.yaml:5: parameters: has a key that is not a string; put it in quotes"),
			Entry("expression key", ext+"parameters:\n  token: {{ .token }}\n", "p.yaml:5: parameters.token: has a key that is not a string; put expressions in quotes"),
			Entry("missing space", ext+"vars: { a: {default:"+secret+"} }\n", "p.yaml:4: vars.a: has a key without a value; a space may be missing after a colon"),
			Entry("merge key", ext+"vars: &v {}\nparameters:\n  <<: *v\n", "p.yaml:6: parameters: merge keys (<<) are not supported"),
			Entry("custom tag", ext+"parameters: { a: !x "+secret+" }\n", "p.yaml:4: parameters.a: has an unsupported YAML tag"),
			Entry("binary", ext+"parameters: { a: !!binary aGk= }\n", "p.yaml:4: parameters.a: has an unsupported YAML tag"),
			Entry("map tag", ext+"parameters: { a: !!set {} }\n", "p.yaml:4: parameters.a: has an unsupported YAML tag"),
			Entry("wrong tag", ext+"parameters: { a: !!int "+secret+" }\n", "p.yaml:4: parameters.a: does not match its YAML tag"),
			Entry("large number", ext+"parameters: { a: 123456789012345678901234567890 }\n", "p.yaml:4: parameters.a: is too large for a number; put text in quotes"),
			Entry("large unsigned", ext+"parameters: { a: 18446744073709551615 }\n", "p.yaml:4: parameters.a: is too large for a number; put text in quotes"),
		)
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
					expectProblems(read(v.typ, of.value), "p.yaml:4: vars.a.default: does not match type "+v.typ)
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
		expectProblems(err, "p.yaml: not valid YAML, near line 4")
	})

	It("follows aliases and keeps the position of the field that uses them", func() {
		p, err := document.ReadPolicy("p.yaml", []byte(policyHead+`extends: x
parameters:
  read: &hosts [a, b]
  write: *hosts
`))
		Expect(err).NotTo(HaveOccurred())
		Expect(p.Parameters).To(HaveKeyWithValue("write", []any{"a", "b"}))
		Expect(p.Source.Errorf("parameters.write", "bad")).To(MatchError("p.yaml:6: parameters.write: bad"))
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
