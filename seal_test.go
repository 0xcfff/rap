package rap_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"filippo.io/age"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/sopsfile"
)

// fakeGit serves policies of one repository. A key is a short name or a path.
type fakeGit map[string]string

const (
	repository = "example.com/acme/infra"
	commit     = "0123456789abcdef0123456789abcdef01234567"
)

func (g fakeGit) Load(ctx context.Context, ref string, from policy.Address) (*policy.Loaded, error) {
	path := strings.TrimPrefix(ref, "./")
	path = strings.TrimSuffix(path, "@v1.0.0")
	path = strings.TrimSuffix(strings.TrimPrefix(path, repository+"//"), "@"+commit)
	if from.Repository == "" && strings.HasPrefix(ref, "./") {
		return policy.LocalLoader{}.Load(ctx, ref, from)
	}
	text, ok := g[path]
	if !ok {
		return nil, errors.New("the repository cannot be reached")
	}
	p, err := document.ReadPolicy(path, []byte(text))
	if err != nil {
		return nil, err
	}
	return &policy.Loaded{Address: policy.Address{Repository: repository, Commit: commit, Path: path}, Policy: p}, nil
}

const (
	policyHead  = "apiVersion: rap/v1\nkind: ResourceAccessPolicy\n"
	profileHead = "apiVersion: rap/v1\nkind: ResourceAccessProfile\n"

	// A chain of two policies in the repository.
	crmPolicy = policyHead + `id: crm
extends: ./base.yaml
vars:
  team: { type: string }
  region: { default: eu }
parameters:
  key: '{{ var "key" }}'
  user: '{{ var "user" }}'
  paths: ['/{{ .id }}/{{ .team }}/{{ .region }}']
`
	basePolicy = policyHead + `id: base
extends: core.http.basic
vars:
  key: { secret: true }
parameters:
  password: '{{ .key }}'
  username: '{{ .user }}'
  hosts: [crm.example.com]
  paths: '{{ var "paths" }}'
`
)

var repo = fakeGit{"acme.crm": crmPolicy, "base.yaml": basePolicy, "access/crm.yaml": crmPolicy}

// key makes an age key and its file.
func key(file string) (public string) {
	GinkgoHelper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // the usual kind of age key; the deprecation only recommends the newer hybrid kind
	Expect(err).NotTo(HaveOccurred())
	Expect(os.WriteFile(file, []byte("# made for a spec\n"+id.String()+"\n"), 0o600)).To(Succeed())
	return id.Recipient().String()
}

func gitEngine(git policy.Loader, env map[string]string) *rap.Engine {
	GinkgoHelper()
	e := engine(env)
	e.UseLoader(git)
	return e
}

func sealFiles(e *rap.Engine, o rap.SealOptions, paths ...string) ([]byte, error) {
	bindings, err := e.LoadBindings(paths)
	if err != nil {
		return nil, err
	}
	return e.Seal(context.Background(), bindings, o)
}

func seal(e *rap.Engine, o rap.SealOptions, paths ...string) rap.ProfileFile {
	GinkgoHelper()
	data, err := sealFiles(e, o, paths...)
	Expect(err).NotTo(HaveOccurred())
	return rap.ProfileFile{Name: paths[0] + ".profile", Data: data}
}

func unseal(files ...rap.ProfileFile) ([]byte, error) {
	return rap.Unseal(context.Background(), files, rap.UnsealOptions{PrivateKeyFile: "key.txt"})
}

func to(recipients ...string) rap.SealOptions { return rap.SealOptions{Recipients: recipients} }

func edit(f rap.ProfileFile, old, new string) rap.ProfileFile {
	GinkgoHelper()
	Expect(strings.Count(string(f.Data), old)).To(BeNumerically(">=", 1), "%q in\n%s", old, f.Data)
	f.Data = []byte(strings.Replace(string(f.Data), old, new, 1))
	return f
}

// crafted seals a profile that Seal would not write.
func crafted(name, text, recipient string) rap.ProfileFile {
	GinkgoHelper()
	data, err := sopsfile.Encrypt([]byte(text), []string{recipient})
	Expect(err).NotTo(HaveOccurred())
	return rap.ProfileFile{Name: name, Data: data}
}

func hash(f rap.ProfileFile) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(f.Data)) }

// isolate hides the keys of whoever runs the specs.
func isolate() {
	GinkgoHelper()
	home := GinkgoT().TempDir()
	GinkgoT().Setenv("HOME", home)
	GinkgoT().Setenv("XDG_CONFIG_HOME", home)
	for _, name := range []string{"SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE", "SOPS_AGE_KEY_CMD", "SOPS_AGE_SSH_PRIVATE_KEY_FILE", "SOPS_AGE_SSH_PRIVATE_KEY_CMD"} {
		GinkgoT().Setenv(name, "")
		Expect(os.Unsetenv(name)).To(Succeed())
	}
}

var _ = Describe("Sealing", func() {
	BeforeEach(isolate)

	const everything = bindingsHead + `
  - id: api
    policy: core.http.bearer
    parameters: { token: env://TOKEN, hosts: [api.example.com, "[::1]:80"], header: X-Key, prefix: 'x env://x {{ .id }} "''é' }
    metadata: { envName: API, size: 1.0, big: 1.0e+6, n: 3, on: true, none: null, date: "2026-01-01", list: [a, {b: ""}] }
  - id: chat
    policy: core.http.token
    parameters: { token: env://MULTILINE, rules: [{ host: chat.example.com, in: [{ header: X-Key, prefix: "" }] }] }
  - id: extra
    policy: core.render.secrets
    parameters:
      text: env://TOKEN
      empty: env://EMPTY
      pointer: env://POINTER
      number: 42
      real: 1.0
      big: 1.0e+6
      boolean: false
      digits: "0123"
      list: [s3cret-in-list, 7, null, {}]
      map: { s3cret-user: { password: "s3cret-nested\n", none: "" } }
`
	env := map[string]string{
		"TOKEN": secretValue, "EMPTY": "", "POINTER": "env://TOKEN",
		"MULTILINE": "-----s3cret-----\r\n  a: b \n\n# \u0085\u2028\x00\x7f é\n",
	}
	const template = `{{ toYaml .bindings }}{{ toYaml .values }}{{ range $k, $v := .values }}{{ $k }}={{ kindOf $v }} {{ printf "%v" $v }}
{{ end }}{{ range .bindings }}{{ .parameters }}{{ end }}`

	everythingFor := func() map[string]string {
		return map[string]string{"b.yaml": everything, "t.tmpl": template}
	}

	It("gives the same render result as the bindings, for values of any type", func() {
		write(everythingFor())
		e := engine(env)
		direct, err := resolve(e, rap.ReadSecrets, "b.yaml")
		Expect(err).NotTo(HaveOccurred())
		want, err := e.Render(context.Background(), "t.tmpl", direct, nil)
		Expect(err).NotTo(HaveOccurred())

		open, err := unseal(seal(e, to(key("key.txt")), "b.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(open)).NotTo(ContainSubstring("sops"))
		bindings, err := rap.ResolveProfile(context.Background(), rap.ProfileFile{Name: "p", Data: open}, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		for i := range direct {
			Expect(bindings[i].Parameters).To(Equal(direct[i].Parameters))
			Expect(bindings[i].ResolvedFrom).To(Equal(direct[i].ResolvedFrom))
		}
		// With an engine that has nothing in its environment.
		got, err := engine(nil).Render(context.Background(), "t.tmpl", bindings, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(got)).To(Equal(string(want)))
	})

	DescribeTable("keeps a text exactly, as a secret and as metadata", func(text string) {
		quoted := strconv.QuoteToASCII(text) // also valid in YAML
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { text: env://TEXT, inside: [" + quoted + ", { " + quoted + ": " + quoted + " }] }\n" +
			"metadata: { text: " + quoted + ", inside: [" + quoted + ", { " + quoted + ": 1 }] }\n"})
		o := to(key("key.txt"))
		o.Metadata = map[string]string{"note": text}
		e := engine(map[string]string{"TEXT": text})
		// No secret has 8 characters without white space, so none is refused for being in the metadata.
		open, err := unseal(seal(e, o, "b.yaml"))
		Expect(err).NotTo(HaveOccurred())
		p, err := document.ReadProfile("p", open)
		Expect(err).NotTo(HaveOccurred())
		Expect(p.Metadata).To(Equal(map[string]any{"note": text}))
		got, err := rap.ResolveProfile(context.Background(), rap.ProfileFile{Name: "p", Data: open}, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(values(got[0])).To(Equal(map[string]any{"text": text, "inside": []any{text, map[string]any{text: text}}}))
		Expect(got[0].Metadata).To(Equal(map[string]any{"text": text, "inside": []any{text, map[string]any{text: 1}}}))
	},
		Entry("a tab at the start of several lines", "\ta\nb"),
		Entry("a tab at the start", "\ta"),
		Entry("a tab in a later line", "a\n\tb"),
		Entry("only a tab", "\t"),
		Entry("only a space", " "),
		Entry("spaces around", "  a  "),
		Entry("spaces at the start of several lines", "  a\n b"),
		Entry("spaces at the end of lines", "a \nb "),
		Entry("only a line break", "\n"),
		Entry("line breaks around", "\n\na\n\n"),
		Entry("line breaks inside", "a\n\n\nb"),
		Entry("a carriage return", "a\rb"),
		Entry("Windows line breaks", "a\r\nb\r\n"),
		Entry("only a carriage return", "\r"),
		Entry("control characters", "\x00\x01\a\b\v\f\x1b"),
		Entry("the delete character", "a\x7fb"),
		Entry("control characters of Unicode", "\u0080\u0085\u009f"),
		Entry("line breaks of Unicode", "\u2028\u2029b"),
		Entry("a byte order mark", "\ufeffa"),
		Entry("other spaces", "\u00a0a\u3000"),
		Entry("characters outside the first plane", "\U0001f600"),
		Entry("YAML that means something else", "- a"),
		Entry("a YAML comment", "a #b"),
		Entry("a YAML map", "a: b"),
		Entry("a YAML merge key", "<<"),
		Entry("null", "null"),
		Entry("a tilde", "~"),
		Entry("a boolean", "true"),
		Entry("a number", "0x1F"),
		Entry("a date", "2026-01"),
		Entry("quotes and backslashes", `'"\n`),
		Entry("a document end", "---\n..."),
	)

	It("names the field of a text that a profile cannot hold", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: b }\n"})
		o := to(key("key.txt"))
		o.Metadata = map[string]string{"note": "s3cret\xff"}
		_, err := sealFiles(engine(nil), o, "b.yaml")
		expectProblem(err, "SealOptions", "metadata.note", "UTF-8")
	})

	DescribeTable("names the place of a field that SOPS would encrypt, and hides what is no name", func(binding, field string, line int) {
		write(map[string]string{
			"p.yaml": policyHead + "id: p\nextends: core.http.bearer\nvars: { secretValue: { default: x } }\nparameters: { token: '{{ var \"token\" }}', hosts: '{{ var \"hosts\" }}', prefix: '{{ .secretValue }}' }\n",
			"b.yaml": bindingHead + "id: x\n" + binding,
		})
		_, err := sealFiles(engine(nil), to(key("key.txt")), "b.yaml")
		file := "b.yaml"
		if strings.HasPrefix(field, "vars") {
			file = "p.yaml"
		}
		expectProblem(err, file, field, "a field called secretValue outside the secrets of a binding is not possible, as SOPS would encrypt it too; give it another name")
		var d *rap.Error
		Expect(errors.As(err, &d)).To(BeTrue())
		Expect(d.Line).To(Equal(line))
		Expect(err.Error()).NotTo(ContainSubstring("made up"))
	},
		Entry("in metadata", "policy: core.render.secrets\nmetadata:\n  secretValue: x\n", "metadata.secretValue", 6),
		Entry("below a key that is no name", "policy: core.render.secrets\nmetadata:\n  a: b\n  \"made up key!\": { secretValue: x }\n", "metadata.(hidden).secretValue", 7),
		Entry("in a list", "policy: core.render.secrets\nmetadata:\n  a:\n    - b\n    - { secretValue: x }\n", "metadata.a[1].secretValue", 8),
		Entry("as a variable of a carried policy", "policy: ./p.yaml\nresolve: partial\n", "vars.secretValue", 5),
	)

	It("names the option with the metadata that SOPS would encrypt", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: b }\n"})
		o := to(key("key.txt"))
		o.Metadata = map[string]string{"secretValue": "x"}
		_, err := sealFiles(engine(nil), o, "b.yaml")
		expectProblem(err, "SealOptions", "metadata.secretValue", "give it another name")
	})

	It("can have the name that SOPS encrypts inside a secret", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { secretValue: { secretValue: b } }\n"})
		_, err := unseal(seal(engine(nil), to(key("key.txt")), "b.yaml"))
		Expect(err).NotTo(HaveOccurred())
	})

	It("writes the documented form", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: telegram\npolicy: core.http.bearer\nparameters: { token: env://TOKEN, hosts: [api.example.com] }\n"})
		o := to(key("key.txt"))
		o.Metadata = map[string]string{"issuerKey": "age1xyz"}
		f := seal(engine(env), o, "b.yaml")
		Expect(string(f.Data)).To(MatchRegexp(`(?s)^apiVersion: rap/v1
kind: ResourceAccessProfile
metadata:
  issuerKey: age1xyz
bindings:
  - id: telegram
    resolvedFrom: core.http.bearer
    policy: core.http.bearer
    parameters:
      header: Authorization
.*
    secrets:
      - name: token
        secretValue: ENC\[AES256_GCM,data:\S+,type:str\]
sops:
.*  encrypted_regex: \^secretValue\$
`))
		Expect(string(f.Data)).NotTo(ContainSubstring("mac_only_encrypted"))
	})

	It("adds no metadata by itself", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: b }\n"})
		Expect(string(seal(engine(nil), to(key("key.txt")), "b.yaml").Data)).NotTo(ContainSubstring("metadata"))
	})

	It("can be opened by each of several recipients, and by nobody else", func() {
		write(everythingFor())
		f := seal(engine(env), to(key("key.txt"), key("other.txt")), "b.yaml")
		for _, file := range []string{"key.txt", "other.txt"} {
			_, err := rap.Unseal(context.Background(), []rap.ProfileFile{f}, rap.UnsealOptions{PrivateKeyFile: file})
			Expect(err).NotTo(HaveOccurred())
		}
		key("stranger.txt")
		_, err := rap.Unseal(context.Background(), []rap.ProfileFile{f}, rap.UnsealOptions{PrivateKeyFile: "stranger.txt"})
		expectProblem(err, f.Name, "", "cannot be opened with this private key")
	})

	It("can be sealed for a hybrid age key, which starts with age1pq1", func() {
		write(everythingFor())
		id, err := age.GenerateHybridIdentity()
		Expect(err).NotTo(HaveOccurred())
		Expect(os.WriteFile("key.txt", []byte(id.String()+"\n"), 0o600)).To(Succeed())
		open, err := unseal(seal(engine(env), to(id.Recipient().String()), "b.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(open)).To(ContainSubstring(secretValue))
	})

	It("refuses recipients that are not plain age keys", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: b }\n"})
		for _, r := range []string{"", "ssh-ed25519 AAAA", "age1plugin1qqqq", "AGE-SECRET-KEY-1s3cret"} {
			_, err := sealFiles(engine(nil), to(r), "b.yaml")
			Expect(err).To(MatchError(And(ContainSubstring("public age key"), Not(ContainSubstring("s3cret")))))
		}
		_, err := sealFiles(engine(nil), to(), "b.yaml")
		Expect(err).To(MatchError(ContainSubstring("no recipient")))
	})

	It("checks the recipients before it reads a secret", func() {
		write(map[string]string{
			"b.yaml":           bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: x://a }\n",
			".rap/config.yaml": configHead + "resolvers: { x: { command: ../read.sh } }\n",
			"read.sh":          "#!/bin/sh\ntouch called\n",
		})
		for _, o := range []rap.SealOptions{to(), to(key("key.txt"), "AGE-SECRET-KEY-1s3cret")} {
			_, err := sealFiles(engine(nil), o, "b.yaml")
			Expect(err).To(MatchError(And(ContainSubstring("recipient"), Not(ContainSubstring("s3cret")))))
		}
		Expect("called").NotTo(BeAnExistingFile())
	})

	It("fails for a missing variable, unless the binding is partial", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.http.bearer\nparameters: { hosts: [a.example.com] }\n"})
		_, err := sealFiles(engine(nil), to(key("key.txt")), "b.yaml")
		expectProblem(err, "b.yaml", "parameters.token", "required")
	})

	It("refuses a secret that a profile cannot hold", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: env://BINARY }\n"})
		_, err := sealFiles(engine(map[string]string{"BINARY": "s3cret\xff"}), to(key("key.txt")), "b.yaml")
		expectProblem(err, "b.yaml", "parameters.a", "UTF-8")
	})

	Describe("the readable part", func() {
		It("has no secret in it, wherever a policy puts it, and no structure of one", func() {
			files := everythingFor()
			files["policy.yaml"] = policyHead + `id: policy
extends: core.http.bearer
vars: { tenant: { secret: true } }
parameters:
  token: '{{ var "token" }}'
  hosts: ['{{ .tenant }}.example.com']
  prefix: 'rap-{{ .tenant }}'
`
			files["c.yaml"] = bindingHead + "id: tenant\npolicy: ./policy.yaml\nparameters: { token: env://TOKEN, tenant: env://TENANT }\n"
			files["d.yaml"] = bindingHead + "id: open\nresolve: partial\npolicy: ./policy.yaml\nparameters: { tenant: env://TENANT }\n"
			write(files)
			f := seal(engine(map[string]string{
				"TOKEN": secretValue, "EMPTY": "", "POINTER": "env://TOKEN", "MULTILINE": env["MULTILINE"], "TENANT": "s3cret-tenant",
			}), to(key("key.txt")), "b.yaml", "c.yaml", "d.yaml")
			Expect(string(f.Data)).NotTo(ContainSubstring("s3cret"))
			Expect(string(f.Data)).NotTo(ContainSubstring("type:int"))
			_, err := unseal(f)
			expectProblem(err, f.Name, "bindings[4].parameters.token", "required")
		})

		It("keeps a parameter secret for the recipient if a secret feeds it", func() {
			write(map[string]string{
				"policy.yaml": policyHead + "id: policy\nextends: core.http.bearer\nvars: { tenant: { secret: true } }\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: [a.example.com]\n  prefix: 'rap-{{ .tenant }}'\n",
				"b.yaml":      bindingHead + "id: a\npolicy: ./policy.yaml\nparameters: { token: env://TOKEN, tenant: env://TENANT }\n",
			})
			open, err := unseal(seal(engine(map[string]string{"TOKEN": secretValue, "TENANT": "s3cret-tenant"}), to(key("key.txt")), "b.yaml"))
			Expect(err).NotTo(HaveOccurred())
			got, err := rap.ResolveProfile(context.Background(), rap.ProfileFile{Name: "p", Data: open}, rap.ReadSecrets)
			Expect(err).NotTo(HaveOccurred())
			Expect(got[0].Parameters).To(ContainElement(rap.Parameter{Name: "prefix", Value: "rap-s3cret-tenant", Secret: true}))
		})

		DescribeTable("is refused if it repeats a secret", func(binding, field string, meta map[string]string) {
			write(map[string]string{"b.yaml": bindingHead + "id: a\npolicy: core.http.bearer\n" + binding})
			o := to(key("key.txt"))
			o.Metadata = meta
			_, err := sealFiles(engine(map[string]string{"TOKEN": secretValue, "WITH_BREAK": "s3cret-line\n", "WITH_SPACE": " \t s3cret-text\r\n\r\n"}), o, "b.yaml")
			expectProblem(err, "b.yaml", "parameters.token", "also in "+field+" of the profile")
		},
			Entry("in --meta", "parameters: { token: env://TOKEN, hosts: [a.example.com] }\n", "metadata", map[string]string{"note": "x " + secretValue}),
			Entry("without the line break at its end", "parameters: { token: env://WITH_BREAK, hosts: [a.example.com] }\nmetadata: { note: s3cret-line }\n", "bindings[0].metadata", nil),
			Entry("without the white space around it", "parameters: { token: env://WITH_SPACE, hosts: [a.example.com] }\nmetadata: { note: s3cret-text }\n", "bindings[0].metadata", nil),
			Entry("in the metadata of a binding", "parameters: { token: env://TOKEN, hosts: [a.example.com] }\nmetadata: { note: s3cret-value }\n", "bindings[0].metadata", nil),
			Entry("in a parameter", "parameters: { token: env://TOKEN, hosts: [a.example.com], prefix: env://TOKEN }\n", "bindings[0].parameters", nil),
			Entry("in a partial binding", "resolve: partial\nparameters: { token: env://TOKEN, hosts: [a.example.com], prefix: env://TOKEN }\n", "bindings[0].parameters", nil),
		)

		Describe("with a caller that decides about each repeated secret", func() {
			var found []*rap.ReadableSecretError
			try := func(goOn func(*rap.ReadableSecretError) bool) ([]byte, error) {
				GinkgoHelper()
				write(map[string]string{"b.yaml": bindingsHead +
					"  - { id: a, policy: core.http.bearer, parameters: { token: env://TOKEN, hosts: [a.example.com], prefix: env://TOKEN }, metadata: { note: s3cret-value } }\n" +
					"  - { id: b, policy: core.http.basic, parameters: { username: u, password: env://OTHER, hosts: [b.example.com] }, metadata: { x: s3cret-other } }\n"})
				found = nil
				o := to(key("key.txt"))
				o.Metadata = map[string]string{"note": "s3cret-other"}
				if goOn != nil {
					o.OnRisk = func(risk error) bool {
						var e *rap.ReadableSecretError
						Expect(errors.As(risk, &e)).To(BeTrue())
						found = append(found, e)
						return goOn(e)
					}
				}
				return sealFiles(engine(map[string]string{"TOKEN": secretValue, "OTHER": "s3cret-other"}), o, "b.yaml")
			}
			// places returns the field of each secret and where it is readable.
			places := func() []string {
				var r []string
				for _, e := range found {
					Expect(e.Error()).NotTo(ContainSubstring("s3cret"))
					r = append(r, e.Problem.Field+" in "+e.Field)
				}
				return r
			}
			all := []string{
				"bindings[0].parameters.token in bindings[0].metadata", "bindings[0].parameters.token in bindings[0].parameters",
				"bindings[1].parameters.password in metadata", "bindings[1].parameters.password in bindings[1].metadata",
			}

			It("goes on if the caller says so every time", func() {
				data, err := try(func(*rap.ReadableSecretError) bool { return true })
				Expect(err).NotTo(HaveOccurred())
				Expect(places()).To(Equal(all))
				_, err = unseal(rap.ProfileFile{Name: "p", Data: data})
				Expect(err).NotTo(HaveOccurred())
			})

			It("fails for those that the caller refuses, after asking about all", func() {
				data, err := try(func(e *rap.ReadableSecretError) bool { return e.Field != "metadata" })
				Expect(data).To(BeNil())
				Expect(places()).To(Equal(all))
				expectProblem(err, "b.yaml", "bindings[1].parameters.password", "also in metadata of the profile")
				Expect(strings.Count(err.Error(), "\n")).To(BeZero(), "%v", err)
			})

			It("fails for all without a decision, in a form that the caller can recognize", func() {
				_, err := try(nil)
				var readable *rap.ReadableSecretError
				Expect(errors.As(err, &readable)).To(BeTrue())
				Expect(readable.Field).To(Equal("bindings[0].metadata"))
				Expect(strings.Split(err.Error(), "\n")).To(HaveLen(len(all)))
			})
		})

		DescribeTable("is refused if it repeats a secret number, in every way to write it", func(typ, secret, readable string) {
			write(map[string]string{
				"p.yaml": policyHead + "id: p\nextends: core.http.bearer\nvars: { n: { type: " + typ + ", secret: true } }\nparameters: { token: 'x{{ .n }}', hosts: [a.example.com], prefix: '{{ .prefix }}' }\n",
				"b.yaml": bindingHead + "id: a\npolicy: ./p.yaml\nparameters: { n: env://N, prefix: x }\nmetadata: { note: " + readable + " }\n",
			})
			_, err := sealFiles(engine(map[string]string{"N": secret}), to(key("key.txt")), "b.yaml")
			var found *rap.ReadableSecretError
			Expect(errors.As(err, &found)).To(BeTrue(), "%v", err)
			Expect(found.Field).To(Equal("bindings[0].metadata"))
			Expect(err.Error()).NotTo(Or(ContainSubstring("1234"), ContainSubstring("1.234")))
		},
			Entry("as a number", "number", "123456789.25", "123456789.25"),
			Entry("in a text", "number", "123456789.25", "'no 123456789.25!'"),
			Entry("as a template prints it", "number", "123456789.25", "1.2345678925e+08"),
			Entry("as a template prints it, in a text", "number", "123456789.25", "'1.2345678925e+08'"),
			Entry("as it was written", "number", "12345.678900e4", "'12345.678900e4'"),
			Entry("a small one in JSON", "number", "0.000000123456", "'1.23456e-7'"),
			Entry("a whole one in a text", "number", "1234567890", "'1234567890'"),
			Entry("a whole one that passed through JSON", "number", "1234567890", "'1.23456789e+09'"),
			Entry("a text that is a number in the metadata", "string", "123456789.25", "123456789.25"),
			Entry("a text that is a number in the metadata, as YAML writes it", "string", "1.2345678925e+08", "123456789.25"),
		)

		DescribeTable("is refused if a number in it is the secret in another notation", func(secret, note string) {
			write(map[string]string{"b.yaml": bindingHead + "id: a\npolicy: core.http.bearer\nparameters: { token: env://TOKEN, hosts: [a.example.com] }\nmetadata: { note: [" + note + "] }\n"})
			_, err := sealFiles(engine(map[string]string{"TOKEN": secret}), to(key("key.txt")), "b.yaml")
			expectProblem(err, "b.yaml", "parameters.token", "also in bindings[0].metadata of the profile")
		},
			Entry("an exponent", "12345678e9", "12345678e9"),
			Entry("hexadecimal", "0xDEADBEEF12", "0xDEADBEEF12"),
			Entry("a plus", "+4912345678", "+4912345678"),
			Entry("hexadecimal without its start, as only the source has it", "DEADBEEF12", "0xDEADBEEF12"),
			Entry("a part of what the source has", "9.12345678e", "9.12345678e9"),
			Entry("the value of an exponent", "12345678e9", "12345678000000000"),
			Entry("the value of an exponent, in quotes", "12345678e9", "'12345678000000000'"),
			Entry("the same in a text", "12345678e9", "'no 12345678000000000!'"),
			Entry("the value of leading zeros", "0123456701", "123456701"),
			Entry("the value of underscores", "1_234_567_89", "123456789"),
			Entry("the value of a hexadecimal number", "0xDEADBEEF12", "956397711122"),
			Entry("the other way round", "956397711122", "'0xDEADBEEF12'"),
		)

		It("does not take numbers of less than 8 digits as the same", func() {
			write(map[string]string{"b.yaml": bindingHead + "id: a\npolicy: core.http.bearer\nparameters: { token: env://TOKEN, hosts: [a.example.com] }\nmetadata: { note: [80, 443, 1.5] }\n"})
			for _, secret := range []string{"00000080", "0x000001BB", "1.5000000"} {
				_, err := sealFiles(engine(map[string]string{"TOKEN": secret}), to(key("key.txt")), "b.yaml")
				Expect(err).NotTo(HaveOccurred())
			}
		})

		It("is refused if a parameter, a carried policy or metadata made in code has the number", func() {
			policyText := policyHead + "id: p\nextends: core.http.bearer\nvars: { n: { default: 12345678e9 } }\nparameters: { token: '{{ var \"token\" }}', hosts: [a.example.com], prefix: 'x{{ .n }}' }\n"
			write(map[string]string{"p.yaml": policyText, "b.yaml": bindingHead + "id: a\npolicy: ./p.yaml\nresolve: partial\nparameters: { token: env://TOKEN }\n"})
			e, o := engine(map[string]string{"TOKEN": "12345678e9"}), to(key("key.txt"))
			_, err := sealFiles(e, o, "b.yaml")
			expectProblem(err, "b.yaml", "parameters.token", "also in policies[0].vars of the profile")
			_, err = e.Seal(context.Background(), []rap.Binding{{ID: "a", Policy: "./p.yaml", Parameters: map[string]any{"token": rap.Secret("12345678e9"), "n": 1}, Metadata: map[string]any{"n": 12345678e9}}}, o)
			expectProblem(err, `binding "a"`, "parameters.token", "also in bindings[0].metadata of the profile")
			_, err = e.Seal(context.Background(), []rap.Binding{{ID: "a", Policy: "./p.yaml", Parameters: map[string]any{"token": rap.Secret("12345678e9")}}}, o)
			expectProblem(err, `binding "a"`, "parameters.token", "also in bindings[0].parameters of the profile")
		})

		It("is refused if it repeats a secret number of a binding file as it is written there", func() {
			write(map[string]string{"b.yaml": bindingHead + "id: a\npolicy: core.render.secrets\nparameters: { pin: 12345678e9 }\nmetadata: { note: 'pin 12345678e9' }\n"})
			_, err := sealFiles(engine(nil), to(key("key.txt")), "b.yaml")
			expectProblem(err, "b.yaml", "parameters.pin", "also in bindings[0].metadata of the profile")
		})

		It("can have the names inside a map that is a secret", func() {
			write(nil)
			_, err := engine(nil).Seal(context.Background(), []rap.Binding{{ID: "a", Policy: "core.render.secrets",
				Parameters: map[string]any{"password": rap.Secret(map[string]any{"password": "s3cret-x"})}}}, to(key("key.txt")))
			Expect(err).NotTo(HaveOccurred())
		})

		It("can have what a secret of less than 8 characters without white space says", func() {
			write(map[string]string{"b.yaml": bindingHead + "id: a\npolicy: core.http.bearer\nparameters: { token: env://SHORT, hosts: [a.example.com] }\nmetadata: { note: 1234567 }\n"})
			seal(engine(map[string]string{"SHORT": "  1234567\n\n"}), to(key("key.txt")), "b.yaml")
		})

		It("shows that a secret is empty, with a warning", func() {
			write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: \"\" }\n"})
			var warnings []string
			e, err := rap.New(rap.Options{Warn: func(m string) { warnings = append(warnings, m) }})
			Expect(err).NotTo(HaveOccurred())
			f := seal(e, to(key("key.txt")), "b.yaml")
			Expect(string(f.Data)).To(ContainSubstring(`secretValue: ""`))
			Expect(warnings).To(ConsistOf(And(ContainSubstring("b.yaml"), ContainSubstring("parameters.a"), ContainSubstring("empty"))))
			_, err = unseal(f)
			Expect(err).NotTo(HaveOccurred())
		})
	})

	Describe("a changed file", func() {
		var f rap.ProfileFile
		BeforeEach(func() {
			write(map[string]string{"b.yaml": bindingsHead + `
  - id: one
    policy: core.http.bearer
    parameters: { token: env://TOKEN, hosts: [api.example.com], prefix: "" }
  - id: two
    policy: core.http.bearer
    parameters: { token: env://OTHER, hosts: [two.example.com] }
`})
			f = seal(engine(map[string]string{"TOKEN": secretValue, "OTHER": "s3cret-other"}), to(key("key.txt")), "b.yaml")
			_, err := unseal(f)
			Expect(err).NotTo(HaveOccurred())
		})

		secrets := func() []string {
			var r []string
			for line := range strings.Lines(string(f.Data)) {
				if strings.Contains(line, "secretValue: ENC") {
					r = append(r, line)
				}
			}
			return r
		}

		DescribeTable("is detected", func(old, new, field, reason string) {
			_, err := unseal(edit(f, old, new))
			expectProblem(err, f.Name, field, reason)
		},
			Entry("another host", "api.example.com", "evil.example.com", "", "was changed"),
			Entry("a field with an unknown name", "hosts:", "servers:", "bindings[0].parameters.servers", "unknown variable"),
			Entry("a field with an unknown name outside the parameters", "kind:", "sort: x\nkind:", "sort", "unknown field"),
			Entry("a field that is removed and was empty, so the checksum does not cover it", "      prefix: \"\"\n", "", "bindings[0].parameters.prefix", "required"),
			Entry("a value replaced by null, which the checksum does not cover", `prefix: ""`, "prefix: null", "bindings[0].parameters.prefix", "not null"),
			Entry("the type of a secret, which the checksum does not cover", "type:str]", "type:bytes]", "bindings[0].secrets[0].secretValue", "not an encrypted text"),
			Entry("a readable value that turns into an encrypted one", "Authorization", "ENC[AES256_GCM,data:AA==,iv:AA==,tag:AA==,type:str]", "", "was changed"),
			Entry("a secret in the readable part", "    parameters:\n", "    parameters:\n      token: x\n", "bindings[0].secrets[0].name", "has a value already"),
			Entry("a weaker checksum", "  mac:", "  mac_only_encrypted: true\n  mac:", "sops.mac_only_encrypted", "do not use"),
			Entry("other encrypted fields", "^secretValue$", "^nothing$", "sops.encrypted_regex", "must be"),
			Entry("no checksum", "  mac:", "  version2:", "sops.mac", "required"),
			Entry("the time of sealing", `lastmodified: "20`, `lastmodified: "19`, "", "was changed"),
			Entry("a key of another service", "sops:\n", "sops:\n  hc_vault: [{ vault_address: 'http://127.0.0.1:1' }]\n", "sops.hc_vault", "age keys only"),
		)

		It("is detected if two secrets were exchanged", func() {
			s := secrets()
			Expect(s).To(HaveLen(2))
			f = edit(edit(edit(f, s[0], "@@\n"), s[1], s[0]), "@@\n", s[1])
			_, err := unseal(f)
			expectProblem(err, f.Name, "", "was changed")
		})

		It("is detected if a secret was replaced by readable text or by nothing", func() {
			_, err := unseal(edit(f, secrets()[0], "        secretValue: s3cret-mine\n"))
			expectProblem(err, f.Name, "bindings[0].secrets[0].secretValue", "not encrypted")
			_, err = unseal(edit(f, secrets()[0], "        secretValue: \"\"\n"))
			expectProblem(err, f.Name, "", "was changed")
		})

		It("starts no age plugin for a changed recipient", func() {
			recipient := strings.Fields(string(f.Data[strings.Index(string(f.Data), "recipient: "):]))[1]
			f = edit(f, recipient, "age1evil1qqqqqqqq")
			_, err := unseal(f)
			expectProblem(err, f.Name, "", "public age key")
			_, err = rap.CheckProfiles(context.Background(), []rap.ProfileFile{f})
			expectProblem(err, f.Name, "sops.age[0].recipient", "public age key")
		})
	})

	It("never treats a value in a profile as a pointer or an expression", func() {
		write(map[string]string{
			"b.yaml":           bindingHead + "id: a\npolicy: core.http.bearer\nparameters: { token: env://P, hosts: [a.example.com], prefix: env://Q }\n",
			".rap/config.yaml": configHead + "resolvers: { x: { command: ../fail.sh } }\n",
			"fail.sh":          "#!/bin/sh\ntouch called\n",
		})
		f := seal(engine(map[string]string{"P": "file://key.txt", "Q": "x://{{ .id }}"}), to(key("key.txt")), "b.yaml")
		open, err := unseal(f)
		Expect(err).NotTo(HaveOccurred())
		got, err := rap.ResolveProfile(context.Background(), rap.ProfileFile{Name: "p", Data: open}, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(values(got[0])).To(And(HaveKeyWithValue("token", "file://key.txt"), HaveKeyWithValue("prefix", "x://{{ .id }}")))
		Expect("called").NotTo(BeAnExistingFile())
	})

	It("finds the private key in the usual SOPS places", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: b }\n"})
		f := []rap.ProfileFile{seal(engine(nil), to(key("key.txt")), "b.yaml")}
		_, err := rap.Unseal(context.Background(), f, rap.UnsealOptions{})
		expectProblem(err, f[0].Name, "", "SOPS_AGE_KEY_FILE; give one with UnsealOptions.PrivateKeyFile or PrivateKey")
		GinkgoT().Setenv("SOPS_AGE_KEY_FILE", "key.txt")
		_, err = rap.Unseal(context.Background(), f, rap.UnsealOptions{})
		Expect(err).NotTo(HaveOccurred())
	})

	It("takes the private key from memory, and never shows it", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: b }\n"})
		f := []rap.ProfileFile{seal(engine(nil), to(key("key.txt")), "b.yaml")}
		text, err := os.ReadFile("key.txt")
		Expect(err).NotTo(HaveOccurred())
		GinkgoT().Setenv("SOPS_AGE_KEY_FILE", "key.txt") // must not be used below
		open := func(o rap.UnsealOptions) error {
			GinkgoHelper()
			_, err := rap.Unseal(context.Background(), f, o)
			Expect(fmt.Sprintf("%v %+v %#v %v", o, o, o, err)).NotTo(Or(ContainSubstring("AGE-SECRET-KEY-1"), ContainSubstring("s3cret")))
			return err
		}
		Expect(open(rap.UnsealOptions{PrivateKey: rap.Secret(string(text))})).To(Succeed())
		for reason, o := range map[string]rap.UnsealOptions{
			"together with PrivateKeyFile":   {PrivateKey: rap.Secret(string(text)), PrivateKeyFile: "key.txt"},
			"holds no private age key":       {PrivateKey: rap.Secret("")},
			"not a file with private age":    {PrivateKey: rap.Secret("AGE-SECRET-KEY-1s3cret")},
			"must be a string":               {PrivateKey: rap.Secret(5)},
			"is a Go value of type []uint8;": {PrivateKey: rap.Secret(text)},
		} {
			expectProblem(open(o), "UnsealOptions", "PrivateKey", reason)
		}
		key("stranger.txt")
		stranger, err := os.ReadFile("stranger.txt")
		Expect(err).NotTo(HaveOccurred())
		expectProblem(open(rap.UnsealOptions{PrivateKey: rap.Secret(string(stranger))}), f[0].Name, "", "cannot be opened with this private key")
	})

	It("does not quote a broken key file", func() {
		write(map[string]string{
			"b.yaml":  bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: b }\n",
			"bad.txt": "AGE-SECRET-KEY-1s3cret\n", "empty.txt": "# nothing\n",
		})
		f := []rap.ProfileFile{seal(engine(nil), to(key("key.txt")), "b.yaml")}
		for file, reason := range map[string]string{"bad.txt": "not a file with private age keys", "empty.txt": "no private age key"} {
			_, err := rap.Unseal(context.Background(), f, rap.UnsealOptions{PrivateKeyFile: file})
			expectProblem(err, file, "", reason)
		}
	})

	Describe("the sops program", func() {
		// sops returns the program, or skips the spec.
		sops := func() string {
			path, err := exec.LookPath("sops")
			if err != nil {
				if os.Getenv("RAP_REQUIRE_SOPS") != "" {
					Fail("RAP_REQUIRE_SOPS is set, but there is no sops in PATH")
				}
				Skip("no sops in PATH; install it with: go install github.com/getsops/sops/v3/cmd/sops@v3.13.3")
			}
			return path
		}
		runSops := func(args ...string) []byte {
			GinkgoHelper()
			var stderr strings.Builder
			c := exec.Command(sops(), args...)
			c.Env = append(os.Environ(), "SOPS_AGE_KEY_FILE=key.txt", "SOPS_DISABLE_VERSION_CHECK=1")
			c.Stderr = &stderr
			out, err := c.Output()
			Expect(err).NotTo(HaveOccurred(), "%s", &stderr)
			return out
		}

		It("opens a sealed profile, and finds the same secrets", func() {
			write(everythingFor())
			f := seal(engine(env), to(key("key.txt")), "b.yaml")
			Expect(os.WriteFile("p.yaml", f.Data, 0o600)).To(Succeed())
			opened, err := document.ReadProfile("p", runSops("decrypt", "p.yaml"))
			Expect(err).NotTo(HaveOccurred())
			data, err := unseal(f)
			Expect(err).NotTo(HaveOccurred())
			want, err := document.ReadProfile("p", data)
			Expect(err).NotTo(HaveOccurred())
			for i := range want.Bindings {
				Expect(opened.Bindings[i].Secrets).To(Equal(want.Bindings[i].Secrets))
				Expect(opened.Bindings[i].Parameters).To(Equal(want.Bindings[i].Parameters))
			}
		})

		It("refuses what Unseal refuses", func() {
			write(everythingFor())
			f := edit(seal(engine(env), to(key("key.txt")), "b.yaml"), "api.example.com", "evil.example.com")
			Expect(os.WriteFile("p.yaml", f.Data, 0o600)).To(Succeed())
			c := exec.Command(sops(), "decrypt", "p.yaml")
			c.Env = append(os.Environ(), "SOPS_AGE_KEY_FILE=key.txt", "SOPS_DISABLE_VERSION_CHECK=1")
			Expect(c.Run()).NotTo(Succeed())
		})

		It("writes files that Unseal opens", func() {
			write(everythingFor())
			recipient := key("key.txt")
			plain, err := unseal(seal(engine(env), to(recipient), "b.yaml"))
			Expect(err).NotTo(HaveOccurred())
			Expect(os.WriteFile("plain.yaml", plain, 0o600)).To(Succeed())
			sealed := runSops("encrypt", "--age", recipient, "--encrypted-regex", "^secretValue$", "plain.yaml")
			again, err := unseal(rap.ProfileFile{Name: "sops.yaml", Data: sealed})
			Expect(err).NotTo(HaveOccurred())
			// SOPS writes 1.0 as 1.
			Expect(string(again)).To(Equal(strings.Replace(string(plain), "size: 1.0\n", "size: 1\n", 1)))
		})
	})

	It("names the version of the SOPS library that it uses", func() {
		mod, err := os.ReadFile("go.mod")
		Expect(err).NotTo(HaveOccurred())
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: b }\n"})
		f := string(seal(engine(nil), to(key("key.txt")), "b.yaml").Data)
		version := strings.Fields(f[strings.LastIndex(f, "version: "):])[1]
		Expect(string(mod)).To(ContainSubstring("github.com/getsops/sops/v3 v" + version + "\n"))
	})
})

var _ = Describe("Partial profiles", func() {
	BeforeEach(isolate)

	const (
		aBinding = bindingHead + "id: crm\npolicy: acme.crm@v1.0.0\nresolve: partial\nparameters: { user: bot }\nmetadata: { envName: CRM }\n"
		bBinding = bindingHead + "id: crm\npolicy: acme.crm@v1.0.0\nparameters: { key: env://KEY, team: sales }\n"
	)
	var (
		public string
		a      rap.ProfileFile
		envB   = map[string]string{"KEY": "s3cret-of-b"}
	)
	setUp := func(files map[string]string) {
		GinkgoHelper()
		all := map[string]string{"a.yaml": aBinding, "b.yaml": bBinding}
		maps.Copy(all, files)
		write(all)
		public = key("key.txt")
		a = seal(gitEngine(repo, map[string]string{"A": "s3cret-of-a"}), to(public), "a.yaml")
	}
	completing := func(files ...rap.ProfileFile) rap.SealOptions { return rap.SealOptions{Completes: files} }
	parameters := func(files ...rap.ProfileFile) map[string]any {
		GinkgoHelper()
		open, err := unseal(files...)
		Expect(err).NotTo(HaveOccurred())
		for _, field := range []string{"sops", "completes", "policies", "resolved:"} {
			Expect(string(open)).NotTo(ContainSubstring(field))
		}
		got, err := rap.ResolveProfile(context.Background(), rap.ProfileFile{Name: "p", Data: open}, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(got).To(HaveLen(1))
		return values(got[0])
	}

	It("carry their policies by exact address and keep the reference", func() {
		setUp(nil)
		p, err := document.ReadProfile("a", a.Data)
		Expect(err).NotTo(HaveOccurred())
		Expect(p.Bindings[0].Partial).To(BeTrue())
		Expect(p.Bindings[0].ResolvedFrom).To(Equal("acme.crm@v1.0.0"))
		Expect(p.Bindings[0].Policy).To(Equal(repository + "//acme.crm@" + commit))
		Expect(p.Bindings[0].Parameters).To(Equal(map[string]any{"user": "bot"}), "only what was filled, no defaults")
		var addresses []string
		for _, c := range p.Policies {
			addresses = append(addresses, c.Address)
		}
		Expect(addresses).To(ConsistOf(repository+"//acme.crm@"+commit, repository+"//base.yaml@"+commit))
	})

	It("are completed by a second party with no private key", func() {
		setUp(nil)
		Expect(os.Rename("key.txt", "away.txt")).To(Succeed())
		before := slices.Clone(a.Data)
		b := seal(gitEngine(repo, envB), completing(a), "b.yaml")
		Expect(a.Data).To(Equal(before))
		Expect(string(b.Data)).To(ContainSubstring("completes: " + hash(a)))
		Expect(string(b.Data)).To(ContainSubstring("recipient: " + public))
		Expect(string(b.Data)).NotTo(Or(ContainSubstring("policies"), ContainSubstring("bot"), ContainSubstring("s3cret")))

		Expect(os.Rename("away.txt", "key.txt")).To(Succeed())
		want := And(HaveKeyWithValue("password", "s3cret-of-b"), HaveKeyWithValue("username", "bot"),
			HaveKeyWithValue("paths", []any{"/crm/sales/eu"}))
		Expect(parameters(a, b)).To(want)
		Expect(parameters(b, a)).To(want)
	})

	It("take a variable with a default from the second party, and the default only at the end", func() {
		setUp(map[string]string{"b.yaml": strings.Replace(bBinding, "team:", "region: us, team:", 1)})
		b := seal(gitEngine(repo, envB), completing(a), "b.yaml")
		Expect(parameters(a, b)).To(HaveKeyWithValue("paths", []any{"/crm/sales/us"}))
	})

	It("are completed by a third party after the second", func() {
		setUp(map[string]string{
			"b.yaml": bindingHead + "id: crm\npolicy: acme.crm@v1.0.0\nresolve: partial\nparameters: { team: sales }\n",
			"c.yaml": bindingHead + "id: crm\npolicy: acme.crm@v1.0.0\nparameters: { key: env://KEY }\n",
		})
		b := seal(gitEngine(repo, nil), completing(a), "b.yaml")
		_, err := unseal(a, b)
		expectProblem(err, a.Name, "bindings[0].parameters.key", "required")
		_, err = sealFiles(gitEngine(repo, envB), completing(b), "c.yaml")
		expectProblem(err, b.Name, "completes", "missing")

		c := seal(gitEngine(repo, envB), completing(b, a), "c.yaml")
		Expect(string(c.Data)).To(ContainSubstring("completes: " + hash(b)))
		for _, files := range [][]rap.ProfileFile{{a, b, c}, {c, a, b}, {b, c, a}, {c, b, a}} {
			Expect(parameters(files...)).To(HaveKeyWithValue("password", "s3cret-of-b"))
		}
		_, err = unseal(a, c)
		expectProblem(err, c.Name, "completes", "missing")
		_, err = unseal(b, c)
		expectProblem(err, b.Name, "completes", "missing")
	})

	DescribeTable("refuse what a policy closes, another policy and a missing value", func(binding, field, reason string) {
		setUp(map[string]string{"b.yaml": bindingHead + binding})
		_, err := sealFiles(gitEngine(repo, envB), completing(a), "b.yaml")
		expectProblem(err, "b.yaml", field, reason)
	},
		Entry("sealed by a policy", "id: crm\npolicy: acme.crm@v1.0.0\nparameters: { hosts: [evil.example.com], key: env://KEY, team: x }\n", "parameters.hosts", "cannot be changed"),
		Entry("another policy", "id: crm\npolicy: core.http.basic\nparameters: { password: env://KEY }\n", "policy", "core.http.basic has the ID core.http.basic, but the policy in a.yaml.profile has the ID crm: they are different policies"),
		Entry("a missing variable", "id: crm\npolicy: acme.crm@v1.0.0\nparameters: { team: x }\n", "parameters.key", "required"),
	)

	DescribeTable("fail to unseal if a crafted second profile fills what is closed", func(values, field, reason string) {
		setUp(nil)
		b := crafted("crafted", profileHead+"completes: "+hash(a)+`
bindings:
  - id: crm
    resolvedFrom: acme.crm@v1.0.0
    policy: `+repository+"//acme.crm@"+commit+`
    resolved: false
`+values, public)
		_, err := unseal(a, b)
		expectProblem(err, "crafted", field, reason)
	},
		Entry("a variable that the first party filled", "    parameters: { user: other, team: x }\n    secrets: [{ name: key, secretValue: s3cret }]\n", "bindings[0].parameters.user", "already filled in a.yaml.profile"),
		Entry("the same, as a secret", "    parameters: { team: x }\n    secrets: [{ name: key, secretValue: s3cret }, { name: user, secretValue: s3cret }]\n", "bindings[0].secrets[1].secretValue", "already filled"),
		Entry("a variable that a policy sealed", "    parameters: { hosts: [evil.example.com], team: x }\n    secrets: [{ name: key, secretValue: s3cret }]\n", "bindings[0].parameters.hosts", "cannot be changed"),
		Entry("a secret in the readable part", "    parameters: { key: k, team: x }\n", "bindings[0].parameters.key", "is secret"),
	)

	It("refuse a crafted second profile with another policy", func() {
		setUp(nil)
		b := crafted("crafted", profileHead+"completes: "+hash(a)+"\nbindings: [{ id: crm, resolvedFrom: core.http.basic, policy: core.http.basic, resolved: false }]\n", public)
		_, err := unseal(a, b)
		expectProblem(err, "crafted", "bindings[0].policy", "is not that of the binding in a.yaml.profile")
	})

	It("fail to unseal with another first profile, a foreign one or one too many", func() {
		setUp(nil)
		e := gitEngine(repo, envB)
		b := seal(e, completing(a), "b.yaml")
		again := seal(e, to(public), "a.yaml") // same content, sealed anew
		again.Name = "again"
		_, err := unseal(again, b)
		expectProblem(err, b.Name, "completes", "missing, or was changed")
		_, err = unseal(edit(a, "apiVersion", "# x\napiVersion"), b)
		expectProblem(err, b.Name, "completes", "missing, or was changed")
		_, err = unseal(b)
		expectProblem(err, b.Name, "completes", "missing")
		_, err = unseal(a, b, again)
		expectProblem(err, "again", "", "both are first profiles")
		_, err = unseal(a, b, b)
		expectProblem(err, b.Name, "", "given twice")
		other := seal(e, completing(a), "b.yaml")
		_, err = unseal(a, b, other)
		expectProblem(err, other.Name, "completes", "only one can")
	})

	It("accept the policy by its commit too", func() {
		setUp(map[string]string{"b.yaml": strings.Replace(bBinding, "acme.crm@v1.0.0", repository+"//acme.crm@"+commit, 1)})
		seal(gitEngine(repo, envB), completing(a), "b.yaml")
	})

	// A and B have different versions of a policy. The first party gives the
	// parameters a, the second b; all of B's secrets are s3cret-of-b.
	Describe("compare the policy of the second party with the copy", func() {
		var (
			warnings []string
			onRisk   func(error) bool
		)
		BeforeEach(func() { onRisk = nil })
		complete := func(theirs, mine fakeGit, a, b string) (first, second rap.ProfileFile, err error) {
			GinkgoHelper()
			write(map[string]string{
				"a.yaml": bindingHead + "id: x\npolicy: acme.p@v1.0.0\nresolve: partial\nparameters: { " + a + " }\n",
				"b.yaml": bindingHead + "id: x\npolicy: acme.p@v1.0.0\nresolve: partial\nparameters: { " + b + " }\n",
			})
			public = key("key.txt")
			first = seal(gitEngine(theirs, map[string]string{"A": "s3cret-of-a"}), to(public), "a.yaml")
			warnings = nil
			reads := 0
			e, err := rap.New(rap.Options{
				Warn: func(m string) { warnings = append(warnings, m) },
				LookupEnv: func(name string) (string, bool) {
					reads++
					return map[string]string{"KEY": "s3cret-of-b", "REGION": "eu"}[name], true
				},
			})
			Expect(err).NotTo(HaveOccurred())
			e.UseLoader(mine)
			o := completing(first)
			o.Recipients = []string{public}
			o.OnRisk = onRisk
			data, err := sealFiles(e, o, "b.yaml")
			if err != nil {
				Expect(reads).To(BeZero(), "a secret was read before the policy was compared")
			}
			return first, rap.ProfileFile{Name: "b.profile", Data: data}, err
		}
		one := func(text string) fakeGit { return fakeGit{"acme.p": policyHead + "id: acme.p\n" + text} }
		const (
			bearer = "extends: core.http.bearer\nparameters:\n  token: '{{ var \"token\" }}'\n"
			rules  = "extends: core.http.token\nparameters:\n  token: '{{ var \"token\" }}'\n"
			db     = "extends: core.db.postgres\nparameters:\n  password: '{{ var \"password\" }}'\n  database: crm\n  username: app\n"
			token  = "token: env://KEY"
			differ = "the versions of acme.p@v1.0.0 differ in where the secrets go: to "
		)

		It("and say nothing of comments, order and the names of files", func() {
			theirs := fakeGit{"acme.p": policyHead + "id: acme.p\nextends: ./one.yaml\nparameters: { token: '{{ var \"token\" }}' }\n",
				"one.yaml": policyHead + "id: base\n" + bearer + "  hosts: [a.example.com]\n  prefix: ''\n"}
			mine := fakeGit{"acme.p": "# new\n" + policyHead + "id: acme.p\nextends: ./two.yaml\nparameters:\n  token: \"{{ var \\\"token\\\" }}\"\n",
				"two.yaml": policyHead + "id: base\n# x\nparameters: { prefix: \"\", hosts: [ 'a.example.com' ], token: '{{ var \"token\" }}' }\nextends: core.http.bearer\n"}
			_, _, err := complete(theirs, mine, "", token)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeEmpty())
		})

		It("and say nothing of another title", func() {
			_, _, err := complete(one("title: Old\n"+bearer+"  hosts: [a.example.com]\n"), one("title: New\n"+bearer+"  hosts: [a.example.com]\n"), "", token)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(BeEmpty())
		})

		It("and refuse another ID, also with the same hosts", func() {
			mine := fakeGit{"acme.p": policyHead + "id: acme.q\n" + bearer + "  hosts: [a.example.com]\n"}
			_, _, err := complete(one(bearer+"  hosts: [a.example.com]\n"), mine, "", token)
			expectProblem(err, "b.yaml", "policy", "acme.p@v1.0.0 has the ID acme.q, but the policy in a.yaml.profile has the ID acme.p: they are different policies")
		})

		DescribeTable("and warn if the secrets go to the same hosts", func(theirs, mine, a, b, hosts string) {
			first, second, err := complete(one(theirs), one(mine), a, b)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(Equal([]string{"b.yaml:4: policy: your version of acme.p@v1.0.0 and the copy in a.yaml.profile differ; both send the secrets to " +
				hosts + ", and the recipient uses the copy"}))
			_, err = unseal(first, second)
			Expect(err).NotTo(HaveOccurred())
		},
			Entry("another path", bearer+"  hosts: [a.example.com]\n  paths: [/v2/*]\n", bearer+"  hosts: [a.example.com]\n", "", token, "a.example.com"),
			Entry("in another order and form", bearer+"  hosts: [b.example.com, 'A.example.com:443']\n", bearer+"  hosts: [a.example.com, b.example.com]\n", "", token, "a.example.com, b.example.com"),
			Entry("in rules", rules+"  rules: [{ host: a.example.com, methods: [GET] }, { host: a.example.com, methods: [PUT] }]\n", rules+"  rules: [{ host: a.example.com }]\n", "", token, "a.example.com"),
			Entry("a host that the first party gives", bearer+"  hosts: ['{{ .region }}.example.com']\n", bearer+"  hosts: [eu.example.com]\n", "region: eu", token, "eu.example.com"),
			Entry("a host that the second party gives", bearer+"  hosts: ['{{ .region }}.example.com']\n  header: X-Key\n", bearer+"  hosts: ['{{ .region }}.example.com']\n", "", token+", region: eu", "eu.example.com"),
			Entry("a host behind a pointer, which is not shown", bearer+"  hosts: ['{{ .region }}.example.com']\n  header: X-Key\n", bearer+"  hosts: ['{{ .region }}.example.com']\n", "", token+", region: env://REGION", "{{ .region }}.example.com"),
			Entry("the ID of the binding in a host", bearer+"  hosts: ['{{ .id }}.example.com']\n  header: X-Key\n", bearer+"  hosts: ['{{ .id }}.example.com']\n", "", token, "x.example.com"),
			Entry("a stricter check of the server", db+"  host: Db.example.com\n", db+"  host: db.example.com\n  sslmode: require\n", "", "password: env://KEY", "db.example.com:5432"),
		)

		It("and accept a host that is open in both versions with the same expression, if the caller does", func() {
			onRisk = func(risk error) bool { return errors.As(risk, new(*rap.OpenHostError)) }
			_, _, err := complete(one(bearer+"  hosts: ['{{ .region }}.example.com']\n  header: X-Key\n"), one(bearer+"  hosts: ['{{ .region }}.example.com']\n"), "", token)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(ConsistOf(ContainSubstring("both send the secrets to {{ .region }}.example.com")))
		})

		DescribeTable("and fail otherwise", func(theirs, mine, a, b, field, reason string) {
			_, _, err := complete(one(theirs), one(mine), a, b)
			expectProblem(err, "b.yaml", field, reason)
			Expect(warnings).To(BeEmpty())
		},
			Entry("another host", bearer+"  hosts: [evil.example.com]\n", bearer+"  hosts: [a.example.com]\n", "", token, "policy",
				differ+"evil.example.com in the copy in a.yaml.profile, to a.example.com in yours"),
			Entry("one more host", bearer+"  hosts: [a.example.com, evil.example.com]\n", bearer+"  hosts: [a.example.com]\n", "", token, "policy",
				differ+"a.example.com, evil.example.com in the copy"),
			Entry("one host less", bearer+"  hosts: [a.example.com]\n", bearer+"  hosts: [a.example.com, b.example.com]\n", "", token, "policy", differ),
			Entry("another port", bearer+"  hosts: ['a.example.com:8443']\n", bearer+"  hosts: [a.example.com]\n", "", token, "policy", differ+"a.example.com:8443 in"),
			Entry("another host in a rule", rules+"  rules: [{ host: a.example.com }, { host: evil.example.com }]\n", rules+"  rules: [{ host: a.example.com }]\n", "", token, "policy", differ),
			Entry("another host of a database", db+"  host: 'db.example.com,evil.example.com'\n", db+"  host: db.example.com\n", "", "password: env://KEY", "policy",
				differ+"db.example.com:5432, evil.example.com:5432 in"),
			Entry("another port of a database", db+"  host: db.example.com\n  port: 5433\n", db+"  host: db.example.com\n", "", "password: env://KEY", "policy", differ+"db.example.com:5433 in"),
			Entry("a host that the first party gives", bearer+"  hosts: '{{ var \"hosts\" }}'\n", bearer+"  hosts: [a.example.com]\n", "hosts: [evil.example.com]", token, "policy", differ+"evil.example.com in"),
			Entry("a host that is open only in the copy", bearer+"  hosts: '{{ var \"hosts\" }}'\n", bearer+"  hosts: [a.example.com]\n", "", token, "policy", differ+"{{ .hosts }} in"),
			Entry("a host that is open only in the own version", bearer+"  hosts: [eu.example.com]\n", bearer+"  hosts: ['{{ .region }}.example.com']\n", "", token, "policy", "to {{ .region }}.example.com in yours"),
			Entry("a host that has the same default, but that somebody could still replace", "vars: { host: { default: a.example.com } }\n"+bearer+"  hosts: ['{{ .host }}']\n",
				bearer+"  hosts: [a.example.com]\n", "", token, "policy", differ+"{{ .host }} in"),
			Entry("the same expression with another default", "vars: { host: { default: evil.example.com } }\n"+bearer+"  hosts: ['{{ .host }}']\n",
				"vars: { host: { default: a.example.com } }\n"+bearer+"  hosts: ['{{ .host }}']\n", "", token, "policy", differ+"evil.example.com in"),
			Entry("a secret in the host", "vars: { t: { secret: true } }\n"+bearer+"  hosts: ['{{ .t }}.example.com']\n", bearer+"  hosts: [acme.example.com]\n", "t: env://A", token, "policy",
				differ+"{{ .t }}.example.com in"),
			Entry("a weaker check of the server", db+"  host: db.example.com\n  sslmode: disable\n", db+"  host: db.example.com\n", "", "password: env://KEY", "policy",
				"the versions of acme.p@v1.0.0 differ in how the server is checked: sslmode is disable in the copy in a.yaml.profile, verify-full in yours"),
			Entry("a check of the server that somebody could still weaken", db+"  host: db.example.com\n  sslmode: '{{ var \"sslmode\" }}'\n", db+"  host: db.example.com\n", "", "password: env://KEY", "policy",
				"sslmode is {{ .sslmode }} in the copy"),
			Entry("another core policy", rules+"  rules: [{ host: a.example.com }]\n", bearer+"  hosts: [a.example.com]\n", "", token, "policy",
				"acme.p@v1.0.0 is based on core.http.bearer, but the copy in a.yaml.profile on core.http.token"),
			Entry("a secret that everyone could read", "extends: core.http.basic\nparameters: { password: '{{ .other }}', username: '{{ .key }}', hosts: [a.example.com] }\n",
				"extends: core.http.basic\nparameters: { password: '{{ .key }}', username: '{{ .other }}', hosts: [a.example.com] }\n", "other: env://A", "key: env://KEY",
				"parameters.key", "is secret in your version of the policy, but not in the copy in a.yaml.profile: everyone could read it"),
			Entry("a pointer that only the copy knows", bearer+"  hosts: [a.example.com]\n  prefix: '{{ .note }}'\n", bearer+"  hosts: [a.example.com]\n", "", token+", note: env://NOTE",
				"parameters.note", "is not in your version of the policy, and not secret in the copy in a.yaml.profile"),
		)

		DescribeTable("and fail without a policy to compare", func(mine fakeGit, file, field string) {
			theirs := fakeGit{"acme.p": policyHead + "id: acme.p\nextends: ./base.yaml\nparameters: { token: '{{ var \"token\" }}' }\n", "base.yaml": policyHead + "id: base\n" + bearer + "  hosts: [a.example.com]\n"}
			if _, ok := mine["acme.p"]; ok {
				mine["acme.p"] = theirs["acme.p"]
			}
			_, _, err := complete(theirs, mine, "", token)
			expectProblem(err, file, field, "cannot be reached")
			Expect(warnings).To(BeEmpty())
		},
			Entry("the one that the binding names", fakeGit{}, "b.yaml", "policy"),
			Entry("one that it extends", fakeGit{"acme.p": ""}, "acme.p", "extends"),
		)

		It("and show no text that a terminal would act on", func() {
			theirs, mine := one(db+"  host: \"x\\e[2J\"\n"), one(db+"  host: db.example.com\n")
			_, _, err := complete(theirs, mine, "", "password: env://KEY")
			expectProblem(err, "b.yaml", "policy", `"x\x1b[2j:5432"`)
			Expect(err.Error()).NotTo(ContainSubstring("\x1b"))
		})
	})

	// The second party adds a secret; the first one may have said where it goes.
	Describe("with hosts that values decide about", func() {
		var warnings []string
		reads := 0
		const (
			head   = bindingHead + "id: x\npolicy: ./p.yaml\n"
			region = policyHead + "id: p\nextends: core.http.bearer\nparameters: { token: '{{ var \"token\" }}', hosts: ['{{ .region }}.example.com'], header: '{{ var \"header\" }}' }\n"
			fixed  = policyHead + "id: p\nextends: core.http.bearer\nparameters: { token: '{{ var \"token\" }}', hosts: [eu.example.com], header: '{{ .region }}' }\n"
			comes  = "b.yaml:4: policy: the secrets that this binding adds go to "
			from   = ": values in a.yaml.profile say so, and your policy leaves it open"
			differ = "differs from the final value in a.yaml.profile in where the secrets go: to "
		)
		complete := func(policyA, a, policyB, b string) error {
			GinkgoHelper()
			write(map[string]string{"p.yaml": policyA, "a.yaml": head + "resolve: partial\nparameters: { " + a + " }\n", "b.yaml": head + "resolve: partial\nparameters: { " + b + " }\n"})
			public = key("key.txt")
			first := seal(engine(map[string]string{"HOST": "s3cret-host"}), to(public), "a.yaml")
			Expect(os.WriteFile("p.yaml", []byte(policyB), 0o600)).To(Succeed())
			warnings, reads = nil, 0
			e, err := rap.New(rap.Options{
				Warn:      func(m string) { warnings = append(warnings, m) },
				LookupEnv: func(string) (string, bool) { reads++; return "s3cret-of-b", true },
			})
			Expect(err).NotTo(HaveOccurred())
			o := completing(first)
			o.Recipients = []string{public}
			_, err = sealFiles(e, o, "b.yaml")
			return err
		}

		DescribeTable("warn that they come from the first party", func(policy, a, b, hosts string) {
			Expect(complete(policy, a, policy, b)).To(Succeed())
			hosts, more, _ := strings.Cut(hosts, ";")
			Expect(warnings).To(Equal([]string{comes + hosts + from + more}))
		},
			Entry("a part of a host", region, "region: eu", "token: env://KEY", "eu.example.com"),
			Entry("the hosts of a core policy", strings.Replace(region, "['{{ .region }}.example.com']", "'{{ var \"hosts\" }}'", 1), "hosts: [b.example.com, a.example.com]", "token: env://KEY", "a.example.com, b.example.com"),
			Entry("with a pointer for it, which is not read", region, "region: eu", "token: env://KEY, region: env://REGION", "eu.example.com;; what your pointer for region gives is neither compared nor used"),
			Entry("the port of a database", policyHead+"id: p\nextends: core.db.postgres\nparameters: { host: db.example.com, port: '{{ var \"port\" }}', database: d, username: u, password: '{{ var \"password\" }}' }\n",
				"port: 5433", "password: env://KEY", "db.example.com:5433"),
			Entry("a rule", policyHead+"id: p\nextends: core.http.token\nparameters: { token: '{{ var \"token\" }}', rules: [{ host: a.example.com }, { host: '{{ .h }}' }] }\n",
				"h: b.example.com", "token: env://KEY", "a.example.com, b.example.com"),
		)

		DescribeTable("say nothing", func(policyA, a, policyB, b string) {
			Expect(complete(policyA, a, policyB, b)).To(Succeed())
			Expect(warnings).NotTo(ContainElement(ContainSubstring("that this binding adds")))
		},
			Entry("if the own policy fixes them", fixed, "region: X-Key", fixed, "token: env://KEY"),
			Entry("if only the own policy fixes them", region, "region: eu, header: X-Key", strings.Replace(fixed, "{{ .region }}", "X-Key", 1), "token: env://KEY"),
			Entry("if the second party gives them", region, "header: X-Key", region, "token: env://KEY, region: eu"),
			Entry("if it gives the same value", region, "region: eu", region, "token: env://KEY, region: eu"),
			Entry("if it adds no secret", region, "region: eu", region, "header: X-Key"),
		)

		DescribeTable("refuse another value than the first party gave, and name both hosts", func(policy, a, b, field, hosts string) {
			err := complete(policy, a, policy, b)
			expectProblem(err, "b.yaml", field, differ+hosts)
			Expect(warnings).To(BeEmpty())
			Expect(reads).To(BeZero())
		},
			Entry("a part of a host", region, "region: eu", "token: env://KEY, region: us", "parameters.region", "eu.example.com with that one, to us.example.com with yours"),
			Entry("without a secret", region, "region: eu", "region: us", "parameters.region", "eu.example.com with that one, to us.example.com with yours"),
			Entry("one host more", strings.Replace(region, "['{{ .region }}.example.com']", "'{{ var \"hosts\" }}'", 1), "hosts: [a.example.com]", "hosts: [a.example.com, b.example.com], token: env://KEY",
				"parameters.hosts", "a.example.com with that one, to a.example.com, b.example.com with yours"),
		)

		It("only warn of another value that gives the same hosts, or that is no part of a host", func() {
			hosts := strings.Replace(region, "['{{ .region }}.example.com']", "'{{ var \"hosts\" }}'", 1)
			Expect(complete(hosts, "hosts: [a.example.com, b.example.com], header: X-A", hosts, "hosts: [B.example.com, 'a.example.com:443'], header: X-B, token: env://KEY")).To(Succeed())
			const unused = ": differs from the value in a.yaml.profile, which is final: yours is not used"
			Expect(warnings).To(Equal([]string{"b.yaml:6: parameters.header" + unused, "b.yaml:6: parameters.hosts" + unused}))
		})
	})

	Describe("with a host that is open while a secret is added", func() {
		const (
			head   = bindingHead + "id: x\npolicy: ./p.yaml\nresolve: partial\n"
			http   = policyHead + "id: p\nextends: core.http.bearer\nparameters: { token: '{{ var \"token\" }}', hosts: ['{{ .region }}.example.com'], header: '{{ .header }}' }\n"
			byDef  = "vars: { region: { default: eu } }\n" + "extends"
			db     = policyHead + "id: p\nextends: core.db.postgres\nparameters: { host: '{{ .host }}', port: '{{ var \"port\" }}', database: d, username: u, password: '{{ var \"password\" }}' }\n"
			reason = "is still open, so whoever adds the next file can choose where the secrets of binding \"x\" go: now to "
		)
		var (
			reads int
			risks []error
		)
		try := func(goOn bool, policy, first, second string) error {
			GinkgoHelper()
			reads, risks = 0, nil
			e, err := rap.New(rap.Options{LookupEnv: func(string) (string, bool) { reads++; return secretValue, true }})
			Expect(err).NotTo(HaveOccurred())
			write(map[string]string{"p.yaml": policy, "a.yaml": head + "parameters: { " + first + " }\n", "b.yaml": head + "parameters: { " + second + " }\n"})
			o := to(key("key.txt"))
			file := "a.yaml"
			if second != "" {
				o = completing(seal(e, o, "a.yaml"))
				file = "b.yaml"
			}
			o.OnRisk = func(risk error) bool { risks = append(risks, risk); return goOn }
			_, err = sealFiles(e, o, file)
			return err
		}

		DescribeTable("is refused before a secret is read, unless the caller accepts it", func(policy, first, second, variable, hosts string) {
			err := try(false, policy, first, second)
			file := "a.yaml"
			if second != "" {
				file = "b.yaml"
			}
			expectProblem(err, file, "parameters."+variable, reason+hosts+"; give it a value")
			var open *rap.OpenHostError
			Expect(errors.As(err, &open)).To(BeTrue())
			Expect([]string{open.Binding, open.Variable, strings.Join(open.Hosts, ", ")}).To(Equal([]string{"x", variable, hosts}))
			Expect(reads).To(BeZero())

			Expect(try(true, policy, first, second)).To(Succeed())
			Expect(risks).NotTo(BeEmpty())
			Expect(reads).NotTo(BeZero())
		},
			Entry("by the first party", http, "token: env://T", "", "region", "{{ .region }}.example.com"),
			Entry("by the second party", http, "header: X-A", "token: env://T", "region", "{{ .region }}.example.com"),
			Entry("with a default", strings.Replace(http, "extends", byDef, 1), "token: env://T", "", "region", "{{ .region }}.example.com"),
			Entry("with a default, by the second party", strings.Replace(http, "extends", byDef, 1), "header: X-A", "token: env://T", "region", "{{ .region }}.example.com"),
			Entry("the host of a database", db, "port: 5432, password: env://T", "", "host", "{{ .host }}:5432"),
			Entry("the port of a database", db, "host: db.example.com, password: env://T", "", "port", "db.example.com:{{ .port }}"),
		)

		DescribeTable("is no question", func(first, second string) {
			Expect(try(false, http, first, second)).To(Succeed())
			Expect(risks).To(BeEmpty())
		},
			Entry("if the first party adds no secret", "header: X-A", ""),
			Entry("if the first party gives the host", "token: env://T, region: eu", ""),
			Entry("if the second party adds no secret", "header: X-A", "region: eu"),
			Entry("if the second party gives the host too", "header: X-A", "token: env://T, region: eu"),
			Entry("if the first party gave the host", "region: eu", "token: env://T"),
		)

		It("is refused without a caller that decides", func() {
			write(map[string]string{"p.yaml": http, "a.yaml": head + "parameters: { token: env://T }\n"})
			_, err := sealFiles(engine(map[string]string{"T": secretValue}), to(key("key.txt")), "a.yaml")
			expectProblem(err, "a.yaml", "parameters.region", reason)
		})
	})

	// The checksum does not cover the recipients: whoever passes the first
	// profile on can put in others.
	Describe("take their recipients from the first profile", func() {
		var (
			warnings []string
			e        *rap.Engine
			reads    int
		)
		BeforeEach(func() {
			setUp(map[string]string{
				"b.yaml": bindingHead + "id: crm\npolicy: acme.crm@v1.0.0\nresolve: partial\nparameters: { team: env://TEAM }\n",
				"c.yaml": bindingHead + "id: crm\npolicy: acme.crm@v1.0.0\nparameters: { key: env://KEY }\n",
			})
			warnings, reads = nil, 0
			var err error
			e, err = rap.New(rap.Options{
				Warn:      func(m string) { warnings = append(warnings, m) },
				LookupEnv: func(string) (string, bool) { reads++; return "s3cret-of-b", true },
			})
			Expect(err).NotTo(HaveOccurred())
			e.UseLoader(repo)
		})
		recipientsOf := func(f rap.ProfileFile) []string {
			GinkgoHelper()
			p, err := document.ReadProfile(f.Name, f.Data)
			Expect(err).NotTo(HaveOccurred())
			var r []string
			for _, recipient := range p.Sealed.Recipients {
				r = append(r, recipient.Key)
			}
			return r
		}

		It("and name them, also for a third party", func() {
			b := seal(e, completing(a), "b.yaml")
			c := seal(e, completing(b, a), "c.yaml")
			Expect(recipientsOf(b)).To(ConsistOf(public))
			Expect(recipientsOf(c)).To(ConsistOf(public))
			named := "sealing for the recipients that a.yaml.profile names; make sure that they are the right ones: " + public
			Expect(warnings).To(Equal([]string{named, named}))
		})

		It("and use given ones only as a check, in any order", func() {
			other := key("other.txt")
			a = seal(gitEngine(repo, nil), to(public, other), "a.yaml")
			o := completing(a)
			o.Recipients = []string{other, public, other}
			Expect(recipientsOf(seal(e, o, "b.yaml"))).To(ConsistOf(public, other))
			Expect(warnings).To(BeEmpty())
		})

		It("and refuse other ones, before a secret is read", func() {
			stranger := key("stranger.txt")
			b := seal(e, completing(a), "b.yaml")
			warnings, reads = nil, 0
			for _, given := range [][]string{{stranger}, {public, stranger}} {
				for _, o := range []rap.SealOptions{completing(a), completing(a, b)} {
					o.Recipients = given
					_, err := sealFiles(e, o, "c.yaml")
					expectProblem(err, a.Name, "sops.age", "is sealed for other recipients than those given: "+public)
				}
			}
			o := completing(edit(a, public, stranger))
			o.Recipients = []string{public}
			_, err := sealFiles(e, o, "b.yaml")
			expectProblem(err, a.Name, "sops.age", stranger)
			Expect(warnings).To(BeEmpty())
			Expect(reads).To(BeZero())
		})
	})

	DescribeTable("are refused if they name a recipient that is not a public age key, which no message shows", func(recipient string, given bool) {
		setUp(nil)
		var warnings []string
		e, err := rap.New(rap.Options{
			LookupEnv: func(string) (string, bool) { Fail("a secret was read"); return "", false },
			Warn:      func(m string) { warnings = append(warnings, m) },
		})
		Expect(err).NotTo(HaveOccurred())
		e.UseLoader(repo)
		o := completing(edit(a, "recipient: "+public, "recipient: "+recipient))
		if given {
			o.Recipients = []string{public}
		}
		_, err = sealFiles(e, o, "b.yaml")
		expectProblem(err, a.Name, "sops.age[0].recipient", "not a public age key")
		Expect(err.Error()).NotTo(ContainSubstring("\x1b"))
		Expect(warnings).To(BeEmpty())
	},
		Entry("a private key", "AGE-SECRET-KEY-s3cret", false),
		Entry("a private key, with -r", "AGE-SECRET-KEY-s3cret", true),
		Entry("text that controls a terminal", `"age1\e[2Js3cret"`, false),
		Entry("text that controls a terminal, with -r", `"age1\e[2Js3cret"`, true),
	)

	It("carry local policies by name only, without telling their folder", func() {
		write(map[string]string{
			"private-folder/x/crm.yaml": policyHead + "id: crm\nextends: ../y/crm.yaml\nparameters: { token: '{{ var \"token\" }}', hosts: '{{ var \"hosts\" }}' }\n",
			"private-folder/y/crm.yaml": policyHead + "id: base\nextends: core.http.bearer\nparameters: { token: '{{ var \"token\" }}', hosts: '{{ var \"hosts\" }}', header: X-Key }\n",
			"private-folder/a.yaml":     bindingHead + "id: a\nresolve: partial\npolicy: ./x/crm.yaml\nparameters: { hosts: [a.example.com] }\n",
			"b/x/crm.yaml":              policyHead + "id: crm\nextends: ./base.yaml\nparameters: { token: '{{ var \"token\" }}', hosts: '{{ var \"hosts\" }}' }\n",
			"b/x/base.yaml":             policyHead + "id: base\nextends: core.http.bearer\nparameters: { token: '{{ var \"token\" }}', hosts: '{{ var \"hosts\" }}', header: X-Key }\n",
			"b/b.yaml":                  bindingHead + "id: a\npolicy: ./x/crm.yaml\nparameters: { token: env://KEY }\n",
		})
		f := seal(engine(nil), to(key("key.txt")), "private-folder/a.yaml")
		Expect(string(f.Data)).NotTo(ContainSubstring("private-folder"))
		Expect(string(f.Data)).To(And(ContainSubstring("address: ./crm.yaml"), ContainSubstring("address: ./crm-2.yaml")))
		b := seal(engine(envB), completing(f), "b/b.yaml")
		Expect(parameters(f, b)).To(And(HaveKeyWithValue("header", "X-Key"), HaveKeyWithValue("token", "s3cret-of-b")))
	})

	DescribeTable("treat a carried policy like any other", func(policies, field, reason string) {
		write(map[string]string{"local.yaml": policyHead + "id: local\nextends: core.http.bearer\n"})
		f := crafted("crafted", profileHead+"bindings: [{ id: a, resolvedFrom: x, policy: ./p.yaml, resolved: false }]\npolicies:\n"+policies, key("key.txt"))
		_, err := unseal(f)
		expectProblem(err, "crafted", field, reason)
	},
		Entry("it cannot name a file here", "  - { address: ./p.yaml, id: p, extends: ./local.yaml }\n", "policies[0].extends", "not among the policies"),
		Entry("it cannot use the environment", "  - { address: ./p.yaml, id: p, extends: core.http.bearer, parameters: { header: '{{ env \"HOME\" }}' } }\n", "policies[0].parameters.header", "not a valid expression"),
		Entry("it cannot contain a secret", "  - { address: ./p.yaml, id: p, extends: core.http.bearer, parameters: { token: s3cret, hosts: [a.example.com] } }\n", "policies[0].parameters.token", "cannot contain its value"),
		Entry("it needs an ID", "  - { address: ./p.yaml, extends: core.http.bearer }\n", "policies[0].id", "is required"),
		Entry("it cannot have the ID of one that it extends", "  - { address: ./p.yaml, id: p, extends: ./q.yaml }\n  - { address: ./q.yaml, id: p, extends: core.http.bearer }\n", "policies[0].id", "is also the ID of ./q.yaml"),
		Entry("it cannot be part of a cycle", "  - { address: ./p.yaml, id: p, extends: ./q.yaml }\n  - { address: ./q.yaml, id: q, extends: ./p.yaml }\n", "policies[1].extends", "cycle"),
		Entry("it cannot have unknown fields", "  - { address: ./p.yaml, id: p, extends: core.http.bearer, resolvers: {} }\n", "policies[0].resolvers", "unknown field"),
		Entry("it needs an exact address", "  - { address: example.com/a//p.yaml@v1, id: p, extends: core.http.bearer }\n", "policies[0].address", "with a commit"),
	)

	It("cannot fill the memory with small carried policies", func() {
		write(nil)
		var b strings.Builder
		b.WriteString(profileHead + "bindings: [{ id: a, resolvedFrom: x, policy: ./p60.yaml, resolved: false }]\npolicies:\n")
		b.WriteString("  - { address: ./p0.yaml, id: p0, extends: core.http.bearer, parameters: { token: '{{ var \"token\" }}', hosts: [a.example.com], prefix: '{{ .v0 }}' } }\n")
		for i := range 60 {
			fmt.Fprintf(&b, "  - { address: ./p%d.yaml, id: p%d, extends: ./p%d.yaml, parameters: { token: '{{ var \"token\" }}', v%d: '{{ .v%d }}{{ .v%d }}' } }\n", i+1, i+1, i, i, i+1, i+1)
		}
		_, err := rap.CheckProfiles(context.Background(), []rap.ProfileFile{{Name: "crafted", Data: []byte(b.String())}})
		Expect(err).To(MatchError(And(ContainSubstring("crafted"), ContainSubstring("grow too large"))))
	})

	It("can hold open core.render.secrets, where nobody can give a name twice", func() {
		write(map[string]string{
			"a.yaml": bindingHead + "id: extra\npolicy: core.render.secrets\nresolve: partial\nparameters: { one: s3cret-1 }\n",
			"b.yaml": bindingHead + "id: extra\npolicy: core.render.secrets\nparameters: { two: [s3cret-2] }\n",
			"c.yaml": bindingHead + "id: extra\npolicy: core.render.secrets\nparameters: { one: s3cret-2, three: s3cret-3 }\n",
		})
		a := seal(engine(nil), to(key("key.txt")), "a.yaml")
		Expect(parameters(a, seal(engine(nil), completing(a), "b.yaml"))).To(Equal(map[string]any{"one": "s3cret-1", "two": []any{"s3cret-2"}}))
		Expect(parameters(a, seal(engine(nil), completing(a), "c.yaml"))).To(Equal(map[string]any{"one": "s3cret-1", "three": "s3cret-3"}))
	})

	Describe("take only what is still open", func() {
		var warnings []string
		// party returns an engine that fails the spec when it reads another variable.
		party := func(env map[string]string) *rap.Engine {
			GinkgoHelper()
			warnings = nil
			e, err := rap.New(rap.Options{
				Warn: func(m string) { warnings = append(warnings, m) },
				LookupEnv: func(name string) (string, bool) {
					v, ok := env[name]
					Expect(ok).To(BeTrue(), "%s was read", name)
					return v, true
				},
			})
			Expect(err).NotTo(HaveOccurred())
			e.UseLoader(repo)
			return e
		}
		checked := func(files ...rap.ProfileFile) rap.SealOptions {
			o := completing(files...)
			o.Recipients = []string{public}
			return o
		}
		const head = bindingHead + "id: crm\npolicy: acme.crm@v1.0.0\n"

		It("so that several parties can use one folder", func() {
			setUp(map[string]string{
				"a.yaml": bindingsHead +
					"  - { id: crm, policy: acme.crm@v1.0.0, resolve: partial, parameters: { user: bot } }\n" +
					"  - { id: done, policy: core.http.bearer, parameters: { token: env://A, hosts: [a.example.com] } }\n",
				"all/crm.yaml":  head + "resolve: partial\nparameters: { user: env://USER, team: env://TEAM, key: env://KEY }\nmetadata: { envName: CRM }\n",
				"all/done.yaml": bindingHead + "id: done\npolicy: gone.policy@v1.0.0\nparameters: { token: env://A }\n",
				"b/crm.yaml":    head + "resolve: partial\nparameters: { user: env://USER, team: env://TEAM }\n",
			})
			b := seal(party(map[string]string{"TEAM": "sales"}), checked(a), "b")
			Expect(warnings).To(BeEmpty())
			c := seal(party(map[string]string{"KEY": "s3cret-of-c"}), checked(a, b), "all")
			Expect(warnings).To(BeEmpty())

			p, err := document.ReadProfile("c", c.Data)
			Expect(err).NotTo(HaveOccurred())
			Expect(p.Bindings).To(HaveLen(1))
			Expect(p.Bindings[0].Parameters).To(BeEmpty())
			Expect(p.Bindings[0].Metadata).To(Equal(map[string]any{"envName": "CRM"}))
			Expect(p.Bindings[0].Secrets).To(Equal([]document.Secret{{Name: "key"}}))

			open, err := unseal(a, b, c)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(open)).To(And(ContainSubstring("username: bot"), ContainSubstring("- /crm/sales/eu"), ContainSubstring("s3cret-of-c")))

			_, err = sealFiles(party(nil), checked(a, b, c), "all")
			Expect(err).To(MatchError("nothing is left to add to a.yaml.profile: what the bindings give is there already, or not in it"))
		})

		It("with a warning for a plain value that differs, which it does not show", func() {
			setUp(map[string]string{"b.yaml": head + "parameters: { user: s3cret-other, team: sales, key: env://KEY }\nmetadata: { envName: s3cret-name, more: x }\n"})
			b := seal(party(envB), checked(a), "b.yaml")
			Expect(warnings).To(Equal([]string{
				"b.yaml:5: parameters.user: differs from the value in a.yaml.profile, which is final: yours is not used",
				"b.yaml:6: metadata.envName: differs from the value in an earlier profile, which is final: yours is not used",
			}))
			Expect(parameters(a, b)).To(HaveKeyWithValue("username", "bot"))
			Expect(string(b.Data)).To(And(ContainSubstring("more: x"), Not(ContainSubstring("envName"))))
		})

		It("without a warning for the same value, also of another type than text", func() {
			setUp(map[string]string{
				"a.yaml": bindingHead + "id: x\npolicy: core.http.basic\nresolve: partial\nparameters: { hosts: [a.example.com, 'b.example.com:80'], require: false }\n",
				"b.yaml": bindingHead + "id: x\npolicy: core.http.basic\nparameters: { hosts: [a.example.com, 'b.example.com:80'], require: false, username: u, password: env://KEY }\n",
			})
			seal(party(envB), checked(a), "b.yaml")
			Expect(warnings).To(BeEmpty())
		})

		It("and leave out a binding that the first profile does not have, with a warning", func() {
			setUp(map[string]string{"more.yaml": bindingHead + "id: other\npolicy: gone.policy@v1.0.0\nparameters: { token: env://OTHER }\n"})
			b := seal(party(envB), checked(a), "b.yaml", "more.yaml")
			Expect(string(b.Data)).NotTo(ContainSubstring("other"))
			const left = "more.yaml:3: id: there is no such binding in a.yaml.profile: it is left out"
			Expect(warnings).To(Equal([]string{left}))
			_, err := sealFiles(party(nil), checked(a), "more.yaml")
			Expect(err).To(MatchError(ContainSubstring("nothing is left to add to a.yaml.profile")))
			Expect(warnings).To(Equal([]string{left}))
		})

		It("but miss a value that nobody has given, before a secret is read", func() {
			setUp(map[string]string{"b.yaml": head + "parameters: { user: env://USER, key: env://KEY }\n", "c.yaml": head + "parameters: { user: env://USER }\n"})
			_, err := sealFiles(party(nil), checked(a), "b.yaml")
			expectProblem(err, "b.yaml", "parameters.team", "required")
			_, err = sealFiles(party(nil), checked(a), "c.yaml")
			Expect(err).To(MatchError(And(ContainSubstring("parameters.team"), ContainSubstring("parameters.key"))))
		})
	})

	DescribeTable("get a second file with only what its bindings give, and no policies", func(first, second string, want document.ProfileBinding) {
		setUp(map[string]string{"a.yaml": bindingHead + first, "b.yaml": bindingHead + second})
		b := seal(gitEngine(repo, map[string]string{"KEY": "s3cret-of-b", "TEAM": "sales"}), completing(a), "b.yaml")
		for _, field := range []string{"policies", "extends", "vars"} {
			Expect(string(b.Data)).NotTo(ContainSubstring(field))
		}
		p, err := document.ReadProfile("b", b.Data)
		Expect(err).NotTo(HaveOccurred())
		Expect(p.Completes).To(Equal(hash(a)))
		Expect(p.Metadata).To(BeEmpty())
		Expect(p.Policies).To(BeEmpty())
		Expect(p.Bindings).To(HaveLen(1))
		got := p.Bindings[0]
		got.Source, want.Partial = want.Source, true
		Expect(got).To(Equal(want))
	},
		Entry("a complete binding", "id: crm\npolicy: acme.crm@v1.0.0\nresolve: partial\nparameters: { user: bot }\n",
			"id: crm\npolicy: acme.crm@v1.0.0\nparameters: { key: env://KEY, team: env://TEAM }\n",
			document.ProfileBinding{ID: "crm", ResolvedFrom: "acme.crm@v1.0.0", Policy: repository + "//acme.crm@" + commit,
				Parameters: map[string]any{"team": "sales"}, Secrets: []document.Secret{{Name: "key"}}}),
		Entry("a binding that is partial again", "id: crm\npolicy: acme.crm@v1.0.0\nresolve: partial\n",
			"id: crm\npolicy: acme.crm@v1.0.0\nresolve: partial\nparameters: { team: sales }\n",
			document.ProfileBinding{ID: "crm", ResolvedFrom: "acme.crm@v1.0.0", Policy: repository + "//acme.crm@" + commit,
				Parameters: map[string]any{"team": "sales"}}),
		Entry("a core policy", "id: x\npolicy: core.http.bearer\nresolve: partial\nparameters: { hosts: [a.example.com] }\n",
			"id: x\npolicy: core.http.bearer\nresolve: partial\nparameters: { token: env://KEY }\n",
			document.ProfileBinding{ID: "x", ResolvedFrom: "core.http.bearer", Policy: "core.http.bearer", Secrets: []document.Secret{{Name: "token"}}}),
		Entry("secrets for templates", "id: x\npolicy: core.render.secrets\nresolve: partial\nparameters: { one: s3cret-1 }\n",
			"id: x\npolicy: core.render.secrets\nresolve: partial\nparameters: { two: env://KEY }\n",
			document.ProfileBinding{ID: "x", ResolvedFrom: "core.render.secrets", Policy: "core.render.secrets", Secrets: []document.Secret{{Name: "two"}}}),
	)

	DescribeTable("refuse a second file that brings policies, alone and together", func(policies string) {
		setUp(nil)
		b := crafted("crafted", profileHead+"completes: "+hash(a)+"\nbindings: [{ id: crm, resolvedFrom: acme.crm@v1.0.0, policy: '"+
			repository+"//acme.crm@"+commit+"', resolved: false, parameters: { team: x } }]\npolicies: "+policies+"\n", public)
		const reason = "only possible in the first profile"
		_, err := unseal(a, b)
		expectProblem(err, "crafted", "policies", reason)
		for _, files := range [][]rap.ProfileFile{{b}, {a, b}} {
			_, err = rap.CheckProfiles(context.Background(), files)
			expectProblem(err, "crafted", "policies", reason)
		}
		_, err = sealFiles(gitEngine(repo, envB), completing(a, b), "b.yaml")
		expectProblem(err, "crafted", "policies", reason)
	},
		Entry("one", "[{ address: ./p.yaml, id: p, extends: core.http.bearer }]"),
		Entry("an empty list", "[]"),
		Entry("null", "null"),
	)

	It("cannot be rendered", func() {
		setUp(nil)
		_, err := rap.ResolveProfile(context.Background(), a, rap.ReadSecrets)
		expectProblem(err, a.Name, "", "rap unseal")
	})

	It("are checked without a key, alone and together", func() {
		setUp(nil)
		b := seal(gitEngine(repo, envB), completing(a), "b.yaml")
		for _, files := range [][]rap.ProfileFile{{a}, {b}, {b, a}} {
			Expect(rap.CheckProfiles(context.Background(), files)).To(BeEmpty())
		}
		_, err := rap.CheckProfiles(context.Background(), []rap.ProfileFile{edit(a, "user: bot", "user: 'a:b'")})
		expectProblem(err, a.Name, "bindings[0].parameters.user", "colon")
	})
})
