package sopscompat_test

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/gittest"
)

// step is what one party seals.
type step struct {
	bindings string
	secrets  int // how many encrypted elements its file has
}

// kindOfFile is a profile, or a chain of them, as rap writes it for users.
type kindOfFile struct {
	name     string
	policies map[string]string // local files that the bindings name
	git      map[string]string // files of github.com/acme/infra, version v1.0.0
	metadata map[string]string
	keys     []func() identity // default: one ordinary key
	steps    []step
	// parameters are the variables that have another name as parameters.
	parameters map[string]string
	// parts are the variables that are only a part of a parameter, or of none.
	parts []string
}

const (
	bindingHead  = "apiVersion: rap/v1\nkind: PolicyBinding\n"
	bindingsHead = "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n"
	policyHead   = "apiVersion: rap/v1\nkind: ResourceAccessPolicy\n"
)

// secretTexts are what the pointers in the bindings give.
var secretTexts = map[string]string{
	"TOKEN":     "made-up-token",
	"PASSWORD":  "made-up-password: #'\"\\ é\u2028",
	"EMPTY":     "",
	"KEY":       "-----BEGIN MADE UP KEY-----\nbWFkZS11cA==\n-----END MADE UP KEY-----\n",
	"WINDOWS":   "made-up\r\nlines\r\n",
	"CONTROL":   "made-up\x00\x1b\x7f\u0085\ufeff",
	"INDENTED":  "\tmade-up tab\n  made-up spaces\n",
	"LOOKS_ENC": "ENC[AES256_GCM,data:bWFkZS11cA==,iv:AAAA,tag:AAAA,type:str]",
	"POINTER":   "env://TOKEN",
}

const crmPolicy = policyHead + `id: crm
extends: ./base.yaml
vars:
  team: { type: string }
  region: { default: eu }
  port: { type: number, default: 1.0 }
  tags: { type: list, default: [a, 1, null, true, 1.5, { b: [] }] }
  options: { type: object, default: { "true": "1", "a:b": "" } }
  strict: { type: boolean, default: false }
parameters:
  key: '{{ var "key" }}'
  user: '{{ var "user" }}'
  paths: ['/{{ .id }}/{{ .team }}/{{ .region }}/{{ .port }}/{{ .strict }}']
`

const basePolicy = policyHead + `id: base
extends: core.http.basic
vars:
  key: { type: string, secret: true }
parameters:
  password: '{{ .key }}'
  username: '{{ .user }}'
  hosts: [crm.example.com]
  paths: '{{ var "paths" }}'
`

// kindsOfFiles are all files that rap writes for users. completeness_test.go
// fails if a field or a core policy is in none of them.
var kindsOfFiles = append([]kindOfFile{
	{name: "core.http.bearer", steps: []step{{bindingHead + `id: x
policy: core.http.bearer
parameters: { token: env://TOKEN, hosts: [api.example.com, "[::1]:80"], header: X-Key, prefix: 'x "''é ', methods: [GET, POST], paths: [/a, /b/*], require: false }
`, 1}}},
	{name: "core.http.basic", steps: []step{{bindingHead + `id: x
policy: core.http.basic
parameters: { username: bot, password: env://PASSWORD, hosts: [api.example.com] }
`, 1}}},
	{name: "core.http.token", steps: []step{{bindingHead + `id: x
policy: core.http.token
parameters: { token: env://TOKEN, rules: [{ host: a.example.com, in: [{ header: X-Key, prefix: "" }] }, { host: b.example.com, in: [{ path: true }], methods: [GET] }] }
`, 1}}},
	{name: "core.http.token with the exact place in the path", steps: []step{{bindingHead + `id: x
policy: core.http.token
parameters: { token: env://TOKEN, rules: [{ host: a.example.com, in: [{ path: "/bot<token>/*" }, { path: "/é/<token>" }] }, { host: b.example.com, paths: ["/x/<token>/a"], in: [{ path: "/x/<token>/*" }, { path: true }] }] }
`, 1}}},
	{name: "a chain with a carried policy that has an exact place in the path", policies: map[string]string{"bot.yaml": policyHead + `id: bot
extends: core.http.token
vars: { tenant: { default: main } }
parameters:
  token: '{{ var "token" }}'
  rules: [{ host: a.example.com, in: [{ path: "/{{ .tenant }}/<token>/*" }] }]
`}, parts: []string{"tenant"}, steps: []step{
		{bindingHead + "id: x\npolicy: ./bot.yaml\nresolve: partial\nparameters: { tenant: eu }\n", 0},
		{bindingHead + "id: x\npolicy: ./bot.yaml\nparameters: { token: env://TOKEN }\n", 1},
	}},
	{name: "core.db.postgres", steps: []step{{bindingHead + `id: x
policy: core.db.postgres
parameters: { host: db.example.com, port: 5433, database: crm, username: bot, password: env://PASSWORD, sslmode: require }
`, 1}}},
	{name: "core.render.secrets with texts of all kinds", steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN, b: env://PASSWORD, c: env://KEY, d: env://WINDOWS, e: env://CONTROL, f: env://INDENTED, g: env://LOOKS_ENC, h: env://POINTER, i: "0123", j: "null" }
`, 10}}},
	{name: "secrets with encoding yaml", steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters:
  integer: 42
  float: 1.0
  exponent: 1.0e+6
  boolean: false
  list: [made-up-item, 7, null, {}, [], "", 1.5, "true"]
  map: { made-up-user: { password: "made-up\n\ttext\n", none: "" }, "a:b": ["made-up\r\n"] }
  empty-list: []
  empty-map: {}
  text: env://TOKEN
`, 9}}},
	{name: "no encrypted element: an empty secret", steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://EMPTY }
`, 0}}},
	{name: "no secret at all", steps: []step{{bindingHead + `id: x
policy: core.render.secrets
`, 0}}},
	{name: "an empty secret among others", steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN, b: env://EMPTY, c: env://TOKEN }
`, 2}}},
	{name: "several bindings with metadata of every type", metadata: map[string]string{
		"note": "made\nin\tseveral\n lines ", "date": "2026-01-01", "number": "0123", "empty": "", "a:b": "x", "2026": "é\u2028\U0001f600", "<<": "merge",
	}, steps: []step{{bindingsHead + `
  - id: api
    policy: core.http.bearer
    parameters: { token: env://TOKEN, hosts: [api.example.com] }
    metadata: { envName: API, size: 1.0, big: 1.0e+6, large: 9007199254740993, n: 3, on: true, none: null, date: "2026-01-01", list: [a, { b: "" }, []], "true": x, sops: { mac: x }, zero: -0.0 }
  - id: db
    policy: core.db.postgres
    parameters: { host: db.example.com, database: crm, username: bot, password: env://PASSWORD }
  - id: files
    policy: core.render.secrets
    parameters: { key: env://KEY, list: [1, made-up-item] }
    metadata: { text: "several\nlines", nested: { secretvalue: readable } }
`, 4}}},
	{name: "a policy resolved to its core policy", policies: map[string]string{"crm.yaml": crmPolicy, "base.yaml": basePolicy}, steps: []step{{bindingHead + `id: x
policy: ./crm.yaml
parameters: { key: env://TOKEN, user: bot, team: sales, port: 2.5, strict: true }
`, 1}}},
	{name: "a hybrid key", keys: []func() identity{hybrid}, steps: []step{{bindingHead + `id: x
policy: core.http.bearer
parameters: { token: env://TOKEN, hosts: [api.example.com] }
`, 1}}},
	{name: "several keys of both kinds", keys: []func() identity{ordinary, hybrid, ordinary, hybrid}, steps: []step{{bindingHead + `id: x
policy: core.http.bearer
parameters: { token: env://TOKEN, hosts: [api.example.com] }
`, 1}}},
	{name: "a partial profile of a core policy and its completion", metadata: map[string]string{"party": "a"}, steps: []step{
		{bindingHead + "id: x\npolicy: core.http.bearer\nresolve: partial\nparameters: { hosts: [api.example.com] }\n", 0},
		{bindingHead + "id: x\npolicy: core.http.bearer\nparameters: { token: env://TOKEN }\nmetadata: { envName: X }\n", 1},
	}},
	{name: "a chain of three with carried local policies", policies: map[string]string{"crm.yaml": crmPolicy, "base.yaml": basePolicy},
		keys: []func() identity{ordinary, hybrid}, parameters: map[string]string{"key": "password", "user": "username"}, parts: []string{"team", "tags", "options"}, steps: []step{
			{bindingsHead + `
  - id: crm
    policy: ./crm.yaml
    resolve: partial
    parameters: { user: bot }
    metadata: { envName: CRM }
  - id: other
    policy: core.render.secrets
    parameters: { a: env://KEY, b: [made-up-item] }
`, 2},
			{bindingHead + "id: crm\npolicy: ./crm.yaml\nresolve: partial\nparameters: { team: sales, tags: [], options: {} }\n", 0},
			{bindingHead + "id: crm\npolicy: ./crm.yaml\nparameters: { key: env://PASSWORD }\n", 1},
		}},
	{name: "a chain with policies carried from Git", git: map[string]string{"policies/crm.yaml": crmPolicy, "policies/base.yaml": basePolicy},
		parameters: map[string]string{"key": "password", "user": "username"}, parts: []string{"team"}, steps: []step{
			{bindingHead + "id: crm\npolicy: github.com/acme/infra//policies/crm.yaml@v1.0.0\nresolve: partial\nparameters: { key: env://TOKEN }\n", 1},
			{bindingHead + "id: crm\npolicy: github.com/acme/infra//policies/crm.yaml@v1.0.0\nparameters: { user: bot, team: sales }\n", 0},
		}},
}, filesWithTitles()...)

// Titles are text of the user in the readable part, in a resolved binding and in
// a carried policy.
func filesWithTitles() []kindOfFile {
	var r []kindOfFile
	for _, title := range []string{
		"Internal GitLab", " made-up: #'\"\\ é\U0001f600 ", "- a", "null", "0123", "1.0", "2026-01-01", "<<", "ENC[AES256_GCM,data:AAAA,iv:AAAA,tag:AAAA,type:str]",
	} {
		policies := map[string]string{
			"crm.yaml":  strings.Replace(crmPolicy, "extends:", "title: '"+strings.ReplaceAll(title, "'", "''")+"'\nextends:", 1),
			"base.yaml": strings.Replace(basePolicy, "extends:", "title: '"+strings.ReplaceAll(title, "'", "''")+"'\nextends:", 1),
		}
		const head = bindingHead + "id: x\npolicy: ./crm.yaml\n"
		if title != "<<" { // rap opens no file by sops with this value; see page
			r = append(r, kindOfFile{name: "a resolved binding with the title of its policy: " + title, policies: policies, steps: []step{
				{head + "parameters: { key: env://TOKEN, user: bot, team: sales }\n", 1},
			}})
		}
		r = append(r, kindOfFile{name: "carried policies with a title: " + title, policies: policies,
			parameters: map[string]string{"key": "password", "user": "username"}, parts: []string{"team"}, steps: []step{
				{head + "resolve: partial\nparameters: { user: bot, team: sales }\n", 0},
				{head + "parameters: { key: env://TOKEN }\n", 1},
			}})
	}
	return r
}

// seal makes the files of a kind through the public API.
func (k kindOfFile) seal() (files []rap.ProfileFile, keys []identity, err error) {
	GinkgoHelper()
	dir := GinkgoT().TempDir()
	write := func(name, text string) string {
		GinkgoHelper()
		name = filepath.Join(dir, name)
		Expect(os.WriteFile(name, []byte(text), 0o600)).To(Succeed())
		return name
	}
	for name, text := range k.policies {
		write(name, text)
	}
	o := rap.Options{CacheDir: GinkgoT().TempDir(), LookupEnv: func(name string) (string, bool) {
		text, ok := secretTexts[name]
		return text, ok
	}}
	if len(k.git) > 0 {
		server := gittest.NewServer()
		r := server.Repository("github.com/acme/infra")
		r.Commit(k.git)
		r.Git("tag", "v1.0.0")
		o.GitEnv = server.Env()
	}
	engine, err := rap.New(o)
	Expect(err).NotTo(HaveOccurred())

	makers := k.keys
	if len(makers) == 0 {
		makers = []func() identity{ordinary}
	}
	var public []string
	for _, make := range makers {
		id := make()
		keys, public = append(keys, id), append(public, id.public)
	}
	for i, s := range k.steps {
		o := rap.SealOptions{Metadata: k.metadata}
		if i == 0 {
			o.Recipients = public
		} else {
			o.Metadata, o.Completes = nil, files // sealed for the recipients of the first one
		}
		name := string(rune('a'+i)) + ".yaml"
		bindings, err := engine.LoadBindings([]string{write(name, s.bindings)})
		Expect(err).NotTo(HaveOccurred())
		data, err := engine.Seal(context.Background(), bindings, o)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, rap.ProfileFile{Name: name, Data: data})
	}
	return files, keys, nil
}

func unseal(id identity, files ...rap.ProfileFile) ([]byte, error) {
	GinkgoHelper()
	return rap.Unseal(context.Background(), files, rap.UnsealOptions{PrivateKeyFile: id.file()})
}

// found returns the values of all bindings: parameters and secrets by the ID of
// the binding and their name, which names can change.
func found(profile fields, names map[string]string) map[[2]string]any {
	GinkgoHelper()
	r := map[[2]string]any{}
	bindings, _ := profile.get("bindings").(list)
	for _, b := range bindings {
		b := b.(fields)
		id := b.get("id").(string)
		add := func(name, value any) {
			key := name.(string)
			if n, ok := names[key]; ok {
				key = n
			}
			r[[2]string{id, key}] = value
		}
		parameters, _ := b.get("parameters").(fields)
		for _, p := range parameters {
			add(p.name, p.value)
		}
		secrets, _ := b.get("secrets").(list)
		for _, s := range secrets {
			add(s.(fields).get("name"), s.(fields).without("name"))
		}
	}
	return r
}

var _ = Describe("The files that rap writes", func() {
	for _, k := range kindsOfFiles {
		It(k.name, func() {
			files, keys, err := k.seal()
			Expect(err).NotTo(HaveOccurred())
			opened, err := unseal(keys[0], files...)
			if err != nil {
				Fail(failure("rap cannot unseal its own files", files[0].Data, "rap said: "+err.Error()))
			}
			want := readYAML(opened)

			for i, f := range files {
				encrypted := strings.Count(string(f.Data), document.SecretField+": ENC[AES256_GCM,")
				if encrypted != k.steps[i].secrets {
					Fail(failure("another number of encrypted elements than intended", f.Data, encrypted, k.steps[i].secrets))
				}
				for name, text := range secretTexts {
					if name == "EMPTY" || name == "POINTER" { // the latter is also the start of a pointer
						continue
					}
					for _, form := range []string{text, strings.TrimSpace(text), base64.StdEncoding.EncodeToString([]byte(text))} {
						if strings.Contains(string(f.Data), form) {
							Fail(failure("a secret can be read in the sealed file", f.Data, name))
						}
					}
				}
				for _, id := range keys { // each recipient alone
					plain, err := id.rapDecrypt(f.Data)
					if err != nil {
						Fail(failure("rap cannot open its own file", f.Data, "rap said: "+err.Error()))
					}
					id.expectSame(plain, f.Data)

					data, err := id.sopsJSON(f.Data)
					Expect(err).NotTo(HaveOccurred())
					got := readJSON(data)
					if len(files) == 1 {
						if d := differences(want, got); len(d) > 0 {
							Fail(failure("sops decrypt and rap unseal give different values", f.Data, d...))
						}
						continue
					}
					// A chain is merged by rap only: every value of the file must be in it.
					merged := found(want, nil)
					for place, value := range found(got, k.parameters) {
						if slices.Contains(k.parts, place[1]) {
							continue
						}
						m, ok := merged[place]
						if !ok {
							Fail(failure("rap unseal does not give a value that sops decrypt gives", f.Data, place))
						}
						if d := differences(value, m); len(d) > 0 {
							Fail(failure("sops decrypt and rap unseal give different values", f.Data, append(d, place)...))
						}
					}
				}
			}
		})
	}
})

// SOPS encrypts every field of this name. rap unseal reads only the secrets of
// bindings, so it would give the encrypted text for the others.
var _ = DescribeTable("A field called secretValue that is no secret of a binding is refused",
	func(k kindOfFile) {
		_, _, err := k.seal()
		Expect(err).To(MatchError(ContainSubstring("a field called secretValue outside the secrets of a binding")))
		Expect(err.Error()).NotTo(ContainSubstring("made-up"))
	},
	Entry("in the metadata of the profile", kindOfFile{metadata: map[string]string{"secretValue": "made-up"},
		steps: []step{{bindings: bindingHead + "id: x\npolicy: core.render.secrets\n"}}}),
	Entry("in the metadata of a binding", kindOfFile{
		steps: []step{{bindings: bindingHead + "id: x\npolicy: core.render.secrets\nmetadata: { a: [{ secretValue: made-up }] }\n"}}}),
	Entry("in a parameter of a partial binding", kindOfFile{policies: map[string]string{"crm.yaml": crmPolicy, "base.yaml": basePolicy},
		steps: []step{{bindings: bindingHead + "id: x\npolicy: ./crm.yaml\nresolve: partial\nparameters: { options: { secretValue: made-up } }\n"}}}),
	Entry("in a default of a carried policy", kindOfFile{policies: map[string]string{"crm.yaml": strings.Replace(crmPolicy, `"a:b"`, "secretValue", 1), "base.yaml": basePolicy},
		steps: []step{{bindings: bindingHead + "id: x\npolicy: ./crm.yaml\nresolve: partial\n"}}}),
)
