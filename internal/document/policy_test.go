package document_test

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// secret stands for a secret that a user put into a file by mistake.
const secret = "s3cr3t-value"

// checkError compares the problems in err, one per line, with want.
func checkError(t *testing.T, err error, want ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want %q", want)
	}
	if got := strings.Split(err.Error(), "\n"); !slices.Equal(got, want) {
		t.Errorf("errors:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error shows the secret: %v", err)
	}
	var d *diag.Error
	if !errors.As(err, &d) {
		t.Errorf("%T is not a *diag.Error", err)
	}
}

const policyHead = "apiVersion: rap/v1\nkind: ResourceAccessPolicy\n"

func TestReadPolicy(t *testing.T) {
	p, err := document.ReadPolicy("p.yaml", []byte(policyHead+`extends: core.http.token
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
	if err != nil {
		t.Fatal(err)
	}
	if p.Extends != "core.http.token" {
		t.Errorf("Extends = %q", p.Extends)
	}
	if want := map[string]document.Var{
		"bot":     {},
		"retries": {Type: document.Number, Default: 3, HasDefault: true},
		"key":     {Type: document.String, Secret: true},
		"nothing": {HasDefault: true},
		"methods": {Default: []any{"GET", "{{ .bot }}"}, HasDefault: true},
	}; !reflect.DeepEqual(p.Vars, want) {
		t.Errorf("Vars = %#v\nwant %#v", p.Vars, want)
	}
	if want := map[string]any{
		"token":   `{{ var "token" }}`,
		"ratio":   1.5,
		"require": false,
		"since":   "2026-01-02",
		"answer":  "yes",
		"rules": []any{map[string]any{
			"host": "api.telegram.org",
			"in":   []any{map[string]any{"path": true}},
		}},
	}; !reflect.DeepEqual(p.Parameters, want) {
		t.Errorf("Parameters = %#v\nwant %#v", p.Parameters, want)
	}
	for field, want := range map[string]string{
		"extends":                  "p.yaml:3: extends: bad",
		"vars.methods.default":     "p.yaml:10: vars.methods.default: bad",
		"parameters.rules":         "p.yaml:17: parameters.rules: bad",
		"parameters.rules[0].host": "p.yaml:18: parameters.rules[0].host: bad",
		"parameters.missing":       "p.yaml:11: parameters.missing: bad",
	} {
		if got := p.Source.Errorf(field, "bad").Error(); got != want {
			t.Errorf("position %q, want %q", got, want)
		}
	}
}

func TestReadPolicyErrors(t *testing.T) {
	ext := policyHead + "extends: core.http.token\n"
	for name, tc := range map[string]struct {
		in   string
		want []string
	}{
		"empty":           {"", []string{"p.yaml: is empty"}},
		"only comments":   {"# nothing\n---\n# here\n", []string{"p.yaml: is empty"}},
		"not a map":       {secret, []string{"p.yaml:1: must be a map"}},
		"no header":       {"extends: core.http.token\n", []string{"p.yaml:1: apiVersion: is required", "p.yaml:1: kind: is required"}},
		"other version":   {"apiVersion: rap/v2\nkind: ResourceAccessPolicy\nnew: 1\n", []string{"p.yaml:1: apiVersion: must be rap/v1"}},
		"version type":    {"apiVersion: 1\nkind: ResourceAccessPolicy\n", []string{"p.yaml:1: apiVersion: must be rap/v1"}},
		"other kind":      {"apiVersion: rap/v1\nkind: PolicyBinding\n", []string{"p.yaml:2: kind: must be ResourceAccessPolicy"}},
		"built-in kind":   {"apiVersion: rap/v1\nkind: RenderSecretsPolicy\n", []string{"p.yaml:2: kind: must be ResourceAccessPolicy"}},
		"two policies":    {ext + "---\n" + ext, []string{"p.yaml:5: holds more than one document; a policy file holds exactly one policy"}},
		"no extends":      {policyHead, []string{"p.yaml:1: extends: is required"}},
		"null extends":    {policyHead + "extends:\n", []string{"p.yaml:3: extends: is required"}},
		"empty extends":   {policyHead + "extends: ''\n", []string{"p.yaml:3: extends: is required"}},
		"extends type":    {policyHead + "extends: [" + secret + "]\n", []string{"p.yaml:3: extends: must be a string"}},
		"unknown field":   {ext + "name: x\n", []string{"p.yaml:4: name: unknown field"}},
		"odd field":       {ext + "'" + secret + " x': 1\n", []string{"p.yaml:4: has a field with a wrong name"}},
		"odd var":         {ext + "vars: { '" + secret + " x': {} }\n", []string{"p.yaml:4: vars: has a field with a wrong name"}},
		"several":         {policyHead + "b: 1\na: 1\n", []string{"p.yaml:1: extends: is required", "p.yaml:3: b: unknown field", "p.yaml:4: a: unknown field"}},
		"duplicate":       {ext + "extends: core.http.bearer\n", []string{"p.yaml:4: extends: is given twice"}},
		"deep duplicate":  {ext + "parameters:\n  rules:\n    - host: a\n      host: " + secret + "\n", []string{"p.yaml:7: parameters.rules[0].host: is given twice"}},
		"quoted twice":    {ext + "parameters: { a: 1, 'a': 2 }\n", []string{"p.yaml:4: parameters.a: is given twice"}},
		"parameters type": {ext + "parameters: " + secret + "\n", []string{"p.yaml:4: parameters: must be a map"}},
		"vars type":       {ext + "vars: [a]\n", []string{"p.yaml:4: vars: must be a map"}},
		"var is no map":   {ext + "vars: { a: " + secret + " }\n", []string{"p.yaml:4: vars.a: must be a map"}},
		"var field":       {ext + "vars:\n  a:\n    required: true\n", []string{"p.yaml:6: vars.a.required: unknown field"}},
		"var type":        {ext + "vars: { a: { type: int } }\n", []string{"p.yaml:4: vars.a.type: must be string, number, boolean, list or object"}},
		"var type null":   {ext + "vars: { a: { type: } }\n", []string{"p.yaml:4: vars.a.type: must be string, number, boolean, list or object"}},
		"var secret":      {ext + "vars: { a: { secret: 'yes' } }\n", []string{"p.yaml:4: vars.a.secret: must be true or false"}},
		"var secret null": {ext + "vars: { a: { secret: } }\n", []string{"p.yaml:4: vars.a.secret: must be true or false"}},
		"var id":          {ext + "vars: { id: {} }\n", []string{"p.yaml:4: vars.id: is reserved for the binding's ID"}},
		"var name":        {ext + "vars: { my-key: {} }\n", []string{"p.yaml:4: vars.my-key: must be a name of letters, digits and underscores that does not start with a digit"}},
		"key type":        {ext + "parameters:\n  1: x\n", []string{"p.yaml:5: parameters: has a key that is not a string; put it in quotes"}},
		"expression key":  {ext + "parameters:\n  token: {{ .token }}\n", []string{"p.yaml:5: parameters.token: has a key that is not a string; put expressions in quotes"}},
		"missing space":   {ext + "vars: { a: {default:" + secret + "} }\n", []string{"p.yaml:4: vars.a: has a key without a value; a space may be missing after a colon"}},
		"merge key":       {ext + "vars: &v {}\nparameters:\n  <<: *v\n", []string{"p.yaml:6: parameters: merge keys (<<) are not supported"}},
		"custom tag":      {ext + "parameters: { a: !x " + secret + " }\n", []string{"p.yaml:4: parameters.a: has an unsupported YAML tag"}},
		"binary":          {ext + "parameters: { a: !!binary aGk= }\n", []string{"p.yaml:4: parameters.a: has an unsupported YAML tag"}},
		"map tag":         {ext + "parameters: { a: !!set {} }\n", []string{"p.yaml:4: parameters.a: has an unsupported YAML tag"}},
		"wrong tag":       {ext + "parameters: { a: !!int " + secret + " }\n", []string{"p.yaml:4: parameters.a: does not match its YAML tag"}},
		"large number":    {ext + "parameters: { a: 123456789012345678901234567890 }\n", []string{"p.yaml:4: parameters.a: is too large for a number; put text in quotes"}},
		"large unsigned":  {ext + "parameters: { a: 18446744073709551615 }\n", []string{"p.yaml:4: parameters.a: is too large for a number; put text in quotes"}},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := document.ReadPolicy("p.yaml", []byte(tc.in))
			checkError(t, err, tc.want...)
			if p != nil {
				t.Error("a policy is returned with the error")
			}
		})
	}
}

func TestVarDefaultMatchesType(t *testing.T) {
	values := map[string]string{
		"string": "text", "number": "1.5", "boolean": "true", "list": "[a]", "object": "{ a: b }",
	}
	for _, typ := range slices.Sorted(maps.Keys(values)) {
		for _, of := range slices.Sorted(maps.Keys(values)) {
			in := policyHead + "extends: x\nvars: { a: { type: " + typ + ", default: " + values[of] + " } }\n"
			_, err := document.ReadPolicy("p.yaml", []byte(in))
			if typ == of {
				if err != nil {
					t.Errorf("%s with a %s default: %v", typ, of, err)
				}
				continue
			}
			checkError(t, err, "p.yaml:4: vars.a.default: does not match type "+typ)
		}
		// What an expression gives is known only later.
		in := policyHead + "extends: x\nvars: { a: { type: " + typ + ", default: '{{ .b }}' } }\n"
		if _, err := document.ReadPolicy("p.yaml", []byte(in)); err != nil {
			t.Errorf("%s with an expression: %v", typ, err)
		}
	}
}

func TestSkipsEmptyDocuments(t *testing.T) {
	in := "---\n# a comment\n---\n" + policyHead + "extends: x\n---\n"
	if _, err := document.ReadPolicy("p.yaml", []byte(in)); err != nil {
		t.Error(err)
	}
}

func TestInvalidYAMLHidesContent(t *testing.T) {
	for _, in := range []string{
		"token: \"" + secret + "\n",
		"token: " + secret + ": x\n",
		"token: *" + secret + "\n",
		"token: [" + secret + "\n",
		"token: '" + secret + "' " + secret + "\n",
		"token: " + secret + "\n\tother: " + secret + "\n",
		"token: !<" + secret + "\n",
		"%" + secret + "\n---\na: b\n",
		"token: \"\\q" + secret + "\"\n",
		"token: " + secret + "\xff\n",
	} {
		for name, read := range readers {
			err := read("f.yaml", []byte(in))
			if err == nil {
				t.Errorf("%s accepts %q", name, in)
				continue
			}
			if msg := err.Error(); strings.Contains(msg, secret) || !strings.HasPrefix(msg, "f.yaml: not valid YAML") {
				t.Errorf("%s of %q: %q", name, in, msg)
			}
		}
	}
	_, err := document.ReadPolicy("p.yaml", []byte(policyHead+"extends: x\nvars: a: b\n"))
	checkError(t, err, "p.yaml: not valid YAML, near line 4")
}

func TestAliases(t *testing.T) {
	p, err := document.ReadPolicy("p.yaml", []byte(policyHead+`extends: x
parameters:
  read: &hosts [a, b]
  write: *hosts
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []any{"a", "b"}; !reflect.DeepEqual(p.Parameters["write"], want) {
		t.Errorf("write = %v", p.Parameters["write"])
	}
	if got := p.Source.Errorf("parameters.write", "bad").Error(); got != "p.yaml:6: parameters.write: bad" {
		t.Error(got)
	}
}

func TestAliasAttacks(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("a0: &a0 [x, x]\n")
	for i := range 60 {
		n, m := string(rune('0'+i/10))+string(rune('0'+i%10)), string(rune('0'+(i+1)/10))+string(rune('0'+(i+1)%10))
		if i == 0 {
			n = "0"
		}
		bomb.WriteString("a" + m + ": &a" + m + " [*a" + n + ", *a" + n + "]\n")
	}
	for name, in := range map[string]string{
		"bomb":       bomb.String(),
		"long text":  "a: &a " + strings.Repeat("x", 1<<20) + "\nb: [" + strings.Repeat("*a, ", 1000) + "]\n",
		"cycle":      "a: &a [*a]\n",
		"map cycle":  "a: &a { b: *a }\n",
		"deep lists": "a: " + strings.Repeat("[", 9000) + strings.Repeat("]", 9000) + "\n",
	} {
		for reader, read := range readers {
			err := read("f.yaml", []byte(in))
			if err == nil || !strings.Contains(err.Error(), "too large") {
				t.Errorf("%s of %s: %.200v", reader, name, err)
			}
		}
	}
}

var readers = map[string]func(string, []byte) error{
	"ReadPolicy": func(n string, d []byte) error { _, err := document.ReadPolicy(n, d); return err },
	"ReadConfig": func(n string, d []byte) error { _, err := document.ReadConfig(n, d); return err },
	"ReadValues": func(n string, d []byte) error { _, err := document.ReadValues(n, d); return err },
}
