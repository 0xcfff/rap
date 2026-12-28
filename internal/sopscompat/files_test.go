package sopscompat_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	// code are the bindings of each step if they are made in code.
	code [][]rap.Binding
	// later is the metadata of the profiles after the first one.
	later map[string]string
	// risks are what a forced seal accepts, and exposed the names in secretTexts
	// that are readable because of it.
	risks, exposed []string
	// want is what rap unseal must give. Required for a chain, as sops does not
	// merge: only this proves the merged result.
	want string
	// bySops says what happens to the same content in files by sops.
	bySops reaction
	// parameters are the variables that have another name as parameters.
	parameters map[string]string
	// parts are the variables that are no parameter: the parameter that has the
	// value in it, or unused.
	parts map[string]string
}

const unused = "" // no parameter of the policy uses the variable

// reaction is what sops and rap do with files that sops made of a document.
type reaction string

const (
	bothOpen    reaction = ""
	bothRefuse  reaction = "sops cannot open its own file, and rap refuses it"
	onlyRapSays reaction = "rap refuses a file that sops opens" // a known limit, see page
)

const (
	bindingHead  = "apiVersion: rap/v1\nkind: PolicyBinding\n"
	bindingsHead = "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n"
	wantHead     = "apiVersion: rap/v1\nkind: ResourceAccessProfile\n"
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

const openPolicy = policyHead + `id: open
extends: core.http.bearer
parameters:
  token: '{{ var "token" }}'
  hosts: ['{{ .region }}.example.com']
`

// hiddenPolicy lets the first party keep the host from the second one.
const hiddenPolicy = policyHead + `id: hidden
extends: core.db.postgres
vars: { server: { secret: true } }
parameters: { host: '{{ .server }}', database: crm, username: bot, password: '{{ var "password" }}' }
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
`}, parts: map[string]string{"tenant": "rules"}, want: wantHead + `bindings:
  - { id: x, resolvedFrom: ./bot.yaml, policy: core.http.token, policyId: bot,
      parameters: { rules: [{ host: a.example.com, in: [{ path: /eu/<token>/* }], methods: ["*"], paths: [/eu/<token>/*], require: true }] },
      secrets: [{ name: token, secretValue: made-up-token }] }
`, steps: []step{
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
		"note": "made\nin\tseveral\n lines ", "date": "2026-01-01", "number": "0123", "empty": "", "a:b": "x", "2026": "é\u2028\U0001f600", "null": "null", "true": "true", "windows": "a\r\nb",
	}, steps: []step{{bindingsHead + `
  - id: api
    policy: core.http.bearer
    parameters: { token: env://TOKEN, hosts: [api.example.com] }
    metadata: { envName: API, size: 1.0, big: 1.0e+6, large: 9007199254740993, n: 3, on: true, none: null, date: "2026-01-01", list: [a, { b: "" }, []], "true": x, sops: { mac: x }, day: 2026-01-01, time: 2026-01-01T10:00:00Z, zero: 0, negative: -7, largest: 9223372036854775807, smallest: -9223372036854775808, hexadecimal: 0x1F, tiny: 5e-324, off: false, empty: "", nothing: {}, control: "\x01", numeric: "1.0", yes: "yes", deep: { a: [{ b: [[1.5, null]] }] } }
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
	{name: "metadata with infinity, which JSON does not have", steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN }
metadata: { up: .inf, down: -.inf, none: .nan }
`, 1}}},
	{name: "metadata with a negative zero", bySops: bothRefuse, steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN }
metadata: { zero: -0.0 }
`, 1}}},
	{name: "metadata of a profile with the name <<", bySops: bothRefuse, metadata: map[string]string{"<<": "merge"}, steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN }
`, 1}}},
	{name: "metadata of a binding with the name <<", bySops: bothRefuse, steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN }
metadata: { "<<": merge }
`, 1}}},
	{name: "metadata of a profile with the value <<", bySops: onlyRapSays, metadata: map[string]string{"note": "<<"}, steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN }
`, 1}}},
	{name: "metadata of a binding with the value <<", bySops: onlyRapSays, steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN }
metadata: { note: ["<<"] }
`, 1}}},
	{name: "metadata with a text that sops writes as wrong YAML", bySops: bothRefuse, steps: []step{{bindingHead + `id: x
policy: core.render.secrets
parameters: { a: env://TOKEN }
metadata: { list: ["\tmade\nup", " made\nup"] }
`, 1}}},
	{name: "a chain with metadata of every type in every profile", metadata: map[string]string{"both": "first", "one": "\"1\": é\U0001f600", "number": "0123"},
		later: map[string]string{"both": "second", "two": "made\nup", "date": "2026-01-01"}, want: wantHead + `metadata: { both: first, date: "2026-01-01", number: "0123", one: "\"1\": é\U0001f600", two: "made\nup" }
bindings:
  - { id: x, resolvedFrom: core.http.bearer, policy: core.http.bearer,
      metadata: { a: 1, b: 1.0, c: [a, { b: null }], d: true, e: "", f: -1.5, g: { h: [], i: {} }, j: null, k: "2026-01-01", l: "several\nlines", m: false, "n": 9007199254740993, o: "1.0" },
      parameters: { header: Authorization, hosts: [api.example.com], methods: ["*"], paths: [/*], prefix: "", require: true },
      secrets: [{ name: token, secretValue: made-up-token }] }
`, steps: []step{
			{bindingHead + `id: x
policy: core.http.bearer
resolve: partial
parameters: { hosts: [api.example.com] }
metadata: { a: 1, b: 1.0, c: [a, { b: null }], d: true, e: "" }
`, 0},
			{bindingHead + `id: x
policy: core.http.bearer
resolve: partial
parameters: { prefix: "" }
metadata: { f: -1.5, g: { h: [] , i: {} }, j: null, k: "2026-01-01" }
`, 0},
			{bindingHead + `id: x
policy: core.http.bearer
parameters: { token: env://TOKEN }
metadata: { l: "several\nlines", m: false, n: 9007199254740993, o: "1.0" }
`, 1},
		}},
	{name: "bindings made in code with rap.Secret", metadata: map[string]string{"note": "code"}, want: wantHead + `metadata: { note: code }
bindings:
  - { id: api, resolvedFrom: core.http.bearer, policy: core.http.bearer,
      metadata: { float: 1.0, large: 4611686018427387904, map: { a: 1, b: 2 }, names: [a, "1"], none: null, small: -3 },
      parameters: { header: Authorization, hosts: [api.example.com], methods: ["*"], paths: [/*], prefix: "Bearer ", require: false },
      secrets: [{ name: token, secretValue: "made-up-password: #'\"\\ é\u2028" }] }
  - id: files
    resolvedFrom: core.render.secrets
    policy: core.render.secrets
    secrets:
      - { name: control, secretValue: "made-up\0\e\x7F\u0085\uFEFF" }
      - { name: empty, secretValue: "" }
      - { name: indented, secretValue: "\tmade-up tab\n  made-up spaces\n" }
      - { name: key, secretValue: "-----BEGIN MADE UP KEY-----\nbWFkZS11cA==\n-----END MADE UP KEY-----\n" }
      - { name: list, encoding: yaml, secretValue: "[]" }
      - { name: literal, secretValue: "env://NOT_READ" }
      - { name: map, encoding: yaml, secretValue: "{made-up-user: [\"made-up\\n\\titem\", 7, 1.5, null, true]}" }
      - { name: number, encoding: yaml, secretValue: "42" }
      - { name: pointer, secretValue: made-up-token }
`, steps: []step{{secrets: 9}}, code: [][]rap.Binding{{
		{ID: "api", Policy: "core.http.bearer", Parameters: map[string]any{"token": rap.Secret(secretTexts["PASSWORD"]), "hosts": []string{"api.example.com"}, "require": false},
			Metadata: map[string]any{"small": int8(-3), "large": uint64(1 << 62), "float": 1.0, "names": []string{"a", "1"}, "map": map[string]int{"b": 2, "a": 1}, "none": nil}},
		{ID: "files", Policy: "core.render.secrets", Parameters: map[string]any{
			"key": rap.Secret(secretTexts["KEY"]), "control": rap.Secret(secretTexts["CONTROL"]), "indented": rap.Secret(secretTexts["INDENTED"]),
			"literal": rap.Secret("env://NOT_READ"), "pointer": "env://TOKEN", "empty": rap.Secret(""),
			"map": rap.Secret(map[string]any{"made-up-user": []any{"made-up\n\titem", 7, 1.5, nil, true}}), "number": rap.Secret(uint8(42)), "list": rap.Secret([]string{}),
		}},
	}}},
	{name: "a chain of bindings made in code with rap.Secret", want: wantHead + `bindings:
  - { id: x, resolvedFrom: core.http.bearer, policy: core.http.bearer,
      metadata: { a: 1, b: 1.0 },
      parameters: { header: Authorization, hosts: [api.example.com], methods: ["*"], paths: [/*], prefix: "Bearer ", require: true },
      secrets: [{ name: token, secretValue: "env://TOKEN" }] }
`, steps: []step{{secrets: 0}, {secrets: 1}}, code: [][]rap.Binding{
		{{ID: "x", Policy: "core.http.bearer", Partial: true, Parameters: map[string]any{"hosts": []string{"api.example.com"}}, Metadata: map[string]any{"a": 1}}},
		{{ID: "x", Policy: "core.http.bearer", Parameters: map[string]any{"token": rap.Secret("env://TOKEN")}, Metadata: map[string]any{"b": 1.0}}},
	}},
	{name: "a forced seal with secrets in every readable place", metadata: map[string]string{"note": "it is made-up-token"}, exposed: []string{"TOKEN"},
		risks: []string{"readable: metadata", "readable: bindings[0].metadata", "readable: bindings[0].parameters"}, want: wantHead + `metadata: { note: it is made-up-token }
bindings:
  - { id: x, resolvedFrom: core.http.bearer, policy: core.http.bearer,
      metadata: { note: [made-up-token] },
      parameters: { header: Authorization, hosts: [api.example.com], methods: ["*"], paths: [/*], prefix: made-up-token, require: true },
      secrets: [{ name: token, secretValue: made-up-token }] }
`, steps: []step{{bindingHead + `id: x
policy: core.http.bearer
parameters: { token: env://TOKEN, hosts: [api.example.com], prefix: env://TOKEN }
metadata: { note: [made-up-token] }
`, 1}}},
	{name: "a forced seal with an open host", policies: map[string]string{"open.yaml": openPolicy}, risks: []string{"open host: region"}, parts: map[string]string{"region": "hosts"}, want: wantHead + `bindings:
  - { id: x, resolvedFrom: ./open.yaml, policy: core.http.bearer, policyId: open,
      parameters: { header: Authorization, hosts: [eu.example.com], methods: ["*"], paths: [/*], prefix: "Bearer ", require: true },
      secrets: [{ name: token, secretValue: made-up-token }] }
`, steps: []step{
		{bindingHead + "id: x\npolicy: ./open.yaml\nresolve: partial\nparameters: { token: env://TOKEN }\n", 1},
		{bindingHead + "id: x\npolicy: ./open.yaml\nparameters: { region: eu }\n", 0},
	}},
	{name: "a forced seal with a host that the first profile hides", policies: map[string]string{"hidden.yaml": hiddenPolicy},
		risks: []string{"hidden host: server in a.yaml"}, parameters: map[string]string{"server": "host"}, want: wantHead + `bindings:
  - { id: x, resolvedFrom: ./hidden.yaml, policy: core.db.postgres, policyId: hidden,
      parameters: { database: crm, port: 5432, sslmode: verify-full, username: bot },
      secrets: [{ name: host, secretValue: made-up-token }, { name: password, secretValue: "made-up-password: #'\"\\ é\u2028" }] }
`, steps: []step{
			{bindingHead + "id: x\npolicy: ./hidden.yaml\nresolve: partial\nparameters: { server: env://TOKEN }\n", 1},
			{bindingHead + "id: x\npolicy: ./hidden.yaml\nparameters: { password: env://PASSWORD }\n", 1},
		}},
	{name: "a forced seal with an open host and a readable secret by the second party", policies: map[string]string{"open.yaml": openPolicy}, exposed: []string{"TOKEN"},
		risks: []string{"open host: region", "readable: bindings[0].metadata"}, parts: map[string]string{"region": "hosts"}, want: wantHead + `bindings:
  - { id: x, resolvedFrom: ./open.yaml, policy: core.http.bearer, policyId: open,
      metadata: { a: 1, note: made-up-token },
      parameters: { header: Authorization, hosts: [eu.example.com], methods: ["*"], paths: [/*], prefix: "Bearer ", require: true },
      secrets: [{ name: token, secretValue: made-up-token }] }
`, steps: []step{
			{bindingHead + "id: x\npolicy: ./open.yaml\nresolve: partial\nmetadata: { a: 1 }\n", 0},
			{bindingHead + "id: x\npolicy: ./open.yaml\nresolve: partial\nparameters: { token: env://TOKEN }\nmetadata: { note: made-up-token }\n", 1},
			{bindingHead + "id: x\npolicy: ./open.yaml\nparameters: { region: eu }\n", 0},
		}},
	{name: "a partial profile of a core policy and its completion", metadata: map[string]string{"party": "a"}, want: wantHead + `metadata: { party: a }
bindings:
  - { id: x, resolvedFrom: core.http.bearer, policy: core.http.bearer,
      metadata: { envName: X },
      parameters: { header: Authorization, hosts: [api.example.com], methods: ["*"], paths: [/*], prefix: "Bearer ", require: true },
      secrets: [{ name: token, secretValue: made-up-token }] }
`, steps: []step{
		{bindingHead + "id: x\npolicy: core.http.bearer\nresolve: partial\nparameters: { hosts: [api.example.com] }\n", 0},
		{bindingHead + "id: x\npolicy: core.http.bearer\nparameters: { token: env://TOKEN }\nmetadata: { envName: X }\n", 1},
	}},
	{name: "a chain of three with carried local policies", policies: map[string]string{"crm.yaml": crmPolicy, "base.yaml": basePolicy},
		keys: []func() identity{ordinary, hybrid}, parameters: map[string]string{"key": "password", "user": "username"}, parts: map[string]string{"team": "paths", "tags": unused, "options": unused}, want: wantHead + `bindings:
  - { id: crm, resolvedFrom: ./crm.yaml, policy: core.http.basic, policyId: crm,
      metadata: { envName: CRM },
      parameters: { hosts: [crm.example.com], methods: ["*"], paths: [/crm/sales/eu/1/false], require: true, username: bot },
      secrets: [{ name: password, secretValue: "made-up-password: #'\"\\ é\u2028" }] }
  - { id: other, resolvedFrom: core.render.secrets, policy: core.render.secrets,
      secrets: [{ name: a, secretValue: "-----BEGIN MADE UP KEY-----\nbWFkZS11cA==\n-----END MADE UP KEY-----\n" }, { name: b, encoding: yaml, secretValue: "[made-up-item]" }] }
`, steps: []step{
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
		parameters: map[string]string{"key": "password", "user": "username"}, parts: map[string]string{"team": "paths"}, want: wantHead + `bindings:
  - { id: crm, resolvedFrom: github.com/acme/infra//policies/crm.yaml@v1.0.0, policy: core.http.basic, policyId: crm,
      parameters: { hosts: [crm.example.com], methods: ["*"], paths: [/crm/sales/eu/1/false], require: true, username: bot },
      secrets: [{ name: password, secretValue: made-up-token }] }
`, steps: []step{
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
		bySops := bothOpen
		if title == "<<" {
			bySops = onlyRapSays
		}
		r = append(r, kindOfFile{name: "a resolved binding with the title of its policy: " + title, policies: policies, bySops: bySops, steps: []step{
			{head + "parameters: { key: env://TOKEN, user: bot, team: sales }\n", 1},
		}})
		r = append(r, kindOfFile{bySops: bySops, name: "carried policies with a title: " + title, policies: policies,
			parameters: map[string]string{"key": "password", "user": "username"}, parts: map[string]string{"team": "paths"}, want: wantHead + "bindings:\n  - { id: x, resolvedFrom: ./crm.yaml, policy: core.http.basic, policyId: crm, policyTitle: " + strconv.Quote(title) + `,
      parameters: { hosts: [crm.example.com], methods: ["*"], paths: [/x/sales/eu/1/false], require: true, username: bot },
      secrets: [{ name: password, secretValue: made-up-token }] }
`, steps: []step{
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
	var risks []string
	for i, s := range k.steps {
		o := rap.SealOptions{Metadata: k.metadata}
		if len(k.risks) > 0 {
			o.OnRisk = func(risk error) bool {
				risks = append(risks, riskName(risk))
				return true
			}
		}
		if i == 0 {
			o.Recipients = public
		} else {
			o.Metadata, o.Completes = k.later, files // sealed for the recipients of the first one
		}
		name := string(rune('a'+i)) + ".yaml"
		var bindings []rap.Binding
		if k.code != nil {
			bindings = k.code[i]
		} else {
			var err error
			bindings, err = engine.LoadBindings([]string{write(name, s.bindings)})
			Expect(err).NotTo(HaveOccurred())
		}
		data, err := engine.Seal(context.Background(), bindings, o)
		if err != nil {
			return nil, nil, err
		}
		files = append(files, rap.ProfileFile{Name: name, Data: data})
	}
	Expect(risks).To(ConsistOf(k.risks), "the risks that the seal was forced to take")
	return files, keys, nil
}

func riskName(risk error) string {
	switch risk := risk.(type) {
	case *rap.ReadableSecretError:
		return "readable: " + risk.Field
	case *rap.OpenHostError:
		if risk.HiddenIn != "" {
			return "hidden host: " + risk.Variable + " in " + risk.HiddenIn
		}
		return "open host: " + risk.Variable
	}
	return fmt.Sprintf("a risk of a new type: %T", risk)
}

// readBySops returns the values that sops decrypts. JSON is exact, but has no
// infinity.
func (id identity) readBySops(sealed []byte, inJSON bool) fields {
	GinkgoHelper()
	if inJSON {
		data, err := id.sopsJSON(sealed)
		Expect(err).NotTo(HaveOccurred())
		return readJSON(data)
	}
	data, err := id.sopsYAML(sealed)
	Expect(err).NotTo(HaveOccurred())
	return readYAML(data)
}

// metadataOf returns the metadata of a profile, "", and of each binding by ID.
func metadataOf(profile fields) map[string]fields {
	GinkgoHelper()
	r := map[string]fields{}
	add := func(at string, v any) {
		if v != nil {
			r[at] = v.(fields)
		}
	}
	add("", profile.get("metadata"))
	bindings, _ := profile.get("bindings").(list)
	for _, b := range bindings {
		add(b.(fields).get("id").(string), b.(fields).get("metadata"))
	}
	return r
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
			switch {
			case k.want != "":
				if d := differences(readYAML([]byte(k.want)), want); len(d) > 0 {
					Fail(failure("rap unseal gives other values than the bindings", opened, d...))
				}
				if d := otherTypes("", parseYAML([]byte(k.want)), parseYAML(opened)); len(d) > 0 {
					Fail(failure("rap unseal gives other types than the bindings", opened, d...))
				}
			case len(files) > 1:
				Fail(failure("a chain without the result that rap unseal must give", opened))
			}
			exposed := map[string]bool{}
			metadata := map[string]fields{} // of all files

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
							if slices.Contains(k.exposed, name) {
								exposed[name] = true
								continue
							}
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

					got := id.readBySops(f.Data, inJSON(readYAML(plain)))
					if len(files) == 1 {
						if d := differences(want, got); len(d) > 0 {
							Fail(failure("sops decrypt and rap unseal give different values", f.Data, d...))
						}
						continue
					}
					// A chain is merged by rap only: every value of the file must be in it.
					merged := found(want, nil)
					for place, value := range found(got, k.parameters) {
						if parameter, ok := k.parts[place[1]]; ok {
							// Where it is unused, k.want alone says what comes out.
							if parameter != unused {
								all := fmt.Sprint(merged[[2]string{place[0], parameter}])
								if part := fmt.Sprint(value); part == "" || !strings.Contains(all, part) {
									Fail(failure("rap unseal does not use a value that sops decrypt gives", f.Data, place))
								}
							}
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
					if id == keys[0] {
						for at, m := range metadataOf(got) {
							for _, e := range m {
								if metadata[at].get(e.name.(string)) == nil { // the first profile wins
									metadata[at] = append(metadata[at], e)
								}
							}
						}
					}
				}
			}
			if len(files) > 1 {
				merged := metadataOf(want)
				Expect(merged).To(HaveLen(len(metadata)))
				for at := range metadata {
					byName := func(a, b field) int { return strings.Compare(a.name.(string), b.name.(string)) }
					slices.SortStableFunc(metadata[at], byName)
					if d := differences(metadata[at], merged[at]); len(d) > 0 {
						Fail(failure("rap unseal gives other metadata than sops decrypt", opened, append(d, at)...))
					}
				}
			}
			Expect(exposed).To(HaveLen(len(k.exposed)), "a secret that should be readable is not: the case is wrong")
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
