package render_test

import (
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/render"
)

const secret = "s3cr3t-hunter2"

// access returns a binding that gives access with a token.
func access(id, placeholder string, metadata map[string]any) *policy.ResolvedBinding {
	return &policy.ResolvedBinding{
		Source: diag.Source{File: id + ".yaml"},
		ID:     id,
		Policy: "core.http.bearer",
		Parameters: []policy.Parameter{
			{Name: "hosts", Value: []any{"api.example.com"}},
			{Name: "placeholder", Value: placeholder},
			{Name: "token", Value: secret, Secret: true},
		},
		Metadata: metadata,
	}
}

// secrets returns a core.render.secrets binding.
func secrets(id string, data map[string]string) *policy.ResolvedBinding {
	b := &policy.ResolvedBinding{Source: diag.Source{File: id + ".yaml"}, ID: id, Policy: policy.RenderSecrets}
	for name, value := range data {
		b.Parameters = append(b.Parameters, policy.Parameter{Name: name, Value: value, Secret: true})
	}
	return b
}

func values(file string, data map[string]any) *document.Values {
	return &document.Values{Source: diag.Source{File: file}, Data: data}
}

func TestSpecExample(t *testing.T) {
	text, err := os.ReadFile("../../testdata/render/env.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	got, err := render.Render("env.tmpl", string(text), []*policy.ResolvedBinding{
		access("telegram", "0000000000:rap-telegram-placeholder", map[string]any{"envName": "TELEGRAM_BOT_TOKEN"}),
		access("github-token", "rap-github-token-placeholder", map[string]any{"team": "a"}),
		access("crm", "rap-crm-placeholder", nil),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "TELEGRAM_BOT_TOKEN=0000000000:rap-telegram-placeholder\n" +
		"GITHUB_TOKEN=rap-github-token-placeholder\n" +
		"CRM=rap-crm-placeholder\n\n"
	if string(got) != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRender(t *testing.T) {
	bindings := []*policy.ResolvedBinding{
		access("telegram", "rap-telegram-placeholder", map[string]any{"team": "a", "nothing": nil}),
		secrets("extra", map[string]string{"password": "p@ss /+:?#%"}),
	}
	files := []*document.Values{
		values("one.yaml", map[string]any{"region": "eu", "size": 1, "nested": map[string]any{"a": 1}}),
		values("two.yaml", map[string]any{"region": "us", "nested": map[string]any{"b": []any{"x", true}}}),
	}
	for name, tt := range map[string]struct{ text, want string }{
		"empty":               {``, ``},
		"id":                  {`{{ (first .bindings).id }}`, `telegram`},
		"policy":              {`{{ (first .bindings).policy }}`, `core.http.bearer`},
		"parameters":          {`{{ (first .bindings).parameters.hosts | first }}`, `api.example.com`},
		"parameters, secrets": {`{{ hasKey (first .bindings).parameters "token" }}`, `false`},
		"secrets":             {`{{ (first .bindings).secrets.token }}`, secret},
		"secrets, others":     {`{{ keys (first .bindings).secrets | join "," }}`, `token`},
		"metadata":            {`{{ (first .bindings).metadata.team }}`, `a`},
		"only access":         {`{{ range .bindings }}{{ .id }};{{ end }}`, `telegram;`},
		"value from binding":  {`{{ .values.password }}`, `p@ss /+:?#%`},
		"value from file":     {`{{ .values.size }}`, `1`},
		"later file wins":     {`{{ .values.region }}`, `us`},
		"later file replaces": {`{{ toJson .values.nested }}`, `{"b":["x",true]}`},
		"toYaml":              {`{{ toYaml .values.nested }}`, "b:\n  - x\n  - true"},
		"toYaml, string":      {`{{ toYaml "a: b" }}`, `'a: b'`},
		"envName":             {`{{ envName "github-token" }}`, `GITHUB_TOKEN`},
		"envName, other":      {`{{ envName "db.url" }}`, `DB_URL`},
		"slim-sprig":          {`{{ "a" | upper | repeat 2 }}`, `AA`},
		"if on missing":       {`{{ if .values.nope }}a{{ else }}b{{ end }}`, `b`},
		"default on null":     {`{{ (first .bindings).metadata.nothing | default "d" }}`, `d`},
		"no value in data":    {`{{ "<no value>" }}`, `<no value>`},
		"false and zero":      {`{{ false }}{{ 0 }}{{ "" }}`, `false0`},
		"variables":           {`{{ $x := .values.nope }}{{ $x = 1 }}{{ $x }}`, `1`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := render.Render("t", tt.text, bindings, files)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPostgresURL(t *testing.T) {
	const password = `p@ss w+rd/:?#%&'"\`
	b := &policy.ResolvedBinding{ID: "db", Policy: "core.db.postgres", Parameters: []policy.Parameter{
		{Name: "host", Value: "db.example.com"},
		{Name: "password", Value: password, Secret: true},
		{Name: "port", Value: 5432},
	}}
	got, err := render.Render("t", `{{ range .bindings }}postgres://app:{{ .secrets.password | urlquery | replace "+" "%20" }}@{{ .parameters.host }}:{{ .parameters.port }}/crm{{ end }}`,
		[]*policy.ResolvedBinding{b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(string(got))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := u.User.Password(); p != password || u.Host != "db.example.com:5432" {
		t.Errorf("got %q", got)
	}
}

// fails renders and returns the error, which must name the template or file and
// must not contain the secret or a part of it.
func fails(t *testing.T, text string, bindings []*policy.ResolvedBinding, files []*document.Values, want ...string) {
	t.Helper()
	got, err := render.Render("dir/t.tmpl", text, bindings, files)
	if err == nil {
		t.Fatalf("no error, output %q", got)
	}
	if got != nil {
		t.Errorf("output with an error: %q", got)
	}
	var d *diag.Error
	if !errors.As(err, &d) {
		t.Errorf("not a *diag.Error: %v", err)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%q does not contain %q", err, w)
		}
	}
	for _, s := range []string{secret, "s3cr", "hunter", "czNjcjN0"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error contains a secret: %q", err)
		}
	}
}

func TestRemovedFunctions(t *testing.T) {
	for name, text := range map[string]string{
		"env":           "\n{{ env \"HOME\" }}",
		"expandenv":     "\n{{ expandenv \"$HOME\" }}",
		"getHostByName": "\n{{ getHostByName \"localhost\" }}",
	} {
		fails(t, text, nil, nil, "dir/t.tmpl:2: ", `"`+name+`"`)
	}
}

func TestMissingValues(t *testing.T) {
	bindings := []*policy.ResolvedBinding{{ID: "db", Policy: "core.db.postgres"}}
	for text, want := range map[string]string{
		"\n{{ .values.nope }}":                                                  ".values.nope",
		"\n{{ .nope }}":                                                         ".nope",
		"\n{{ if true }}{{ .values.nope }}{{ end }}":                            ".values.nope",
		"\n{{ if false }}{{ else }}{{ .values.nope }}{{ end }}":                 ".values.nope",
		"\n{{ with .bindings }}{{ $.values.nope }}{{ end }}":                    "$.values.nope",
		"\n{{ range .bindings }}{{ .placeholder }}{{ end }}":                    ".placeholder",
		"\n{{ range .bindings }}{{ .metadata.envName }}{{ end }}":               ".metadata.envName",
		"\n{{ define \"x\" }}{{ .values.nope }}{{ end }}{{ template \"x\" . }}": ".values.nope",
		"\n{{ $x := .values.nope }}{{ $x }}":                                    "$x",
		"\n{{ index .values \"nope\" }}":                                        "index .values",
		"\n{{ .values.nope.deeper }}":                                           "deeper",
		"\n{{ .values.nope | upper }}":                                          "expected string",
		"\n{{ print .values.nope }}":                                            "print",
		"\n{{ println .values.nope }}":                                          "println",
		"\n{{ printf \"%v\" .values.nope }}":                                    "printf",
		"\n{{ toString .values.nope }}":                                         "toString",
		"\n{{ html .values.nope }}":                                             "html",
		"\n{{ js .values.nope }}":                                               "js",
		"\n{{ .values.nope | urlquery }}":                                       "urlquery",
	} {
		t.Run(text, func(t *testing.T) { fails(t, text, bindings, nil, "dir/t.tmpl:2: ", want) })
	}
}

func TestErrorsHideSecrets(t *testing.T) {
	bindings := []*policy.ResolvedBinding{secrets("extra", map[string]string{"s": secret})}
	for text, want := range map[string]string{
		`{{ fail .values.s }}`:                                              "fail",
		`{{ fail (b64enc .values.s) }}`:                                     "fail",
		`{{ fail (printf "bad: %q" .values.s) }}`:                           "fail",
		`{{ .values.s | trunc 6 | fail }}`:                                  "fail",
		`{{ mustToDate "2006" .values.s }}`:                                 "mustToDate",
		`{{ mustFromJson .values.s }}`:                                      "mustFromJson",
		`{{ mustRegexMatch (cat "(" .values.s) "a" }}`:                      "mustRegexMatch",
		`{{ index .values.s 999 }}`:                                         "index",
		`{{ urlParse (cat "http://%zz" .values.s) }}`:                       "urlParse",
		`{{ range .values.s }}{{ end }}`:                                    "",
		`{{ .values.s.x }}`:                                                 "x",
		`{{ template "x" .values.s }}{{ define "x" }}{{ fail . }}{{ end }}`: "fail",
		`{{ "a>: error calling b: " | cat .values.s | fail }}`:              "",
	} {
		t.Run(text, func(t *testing.T) { fails(t, text, bindings, nil, "dir/t.tmpl:1: ", want) })
	}
}

func TestFailShowsItsLiteralMessage(t *testing.T) {
	fails(t, `{{ fail "set region first" }}`, nil, nil, "dir/t.tmpl:1: set region first")
	fails(t, "{{ fail `say \"region\"` }}", nil, nil, `dir/t.tmpl:1: say "region"`)
}

func TestMissingValueMessage(t *testing.T) {
	_, err := render.Render("t.tmpl", "a\n  {{ .values.nope }}", nil, nil)
	if want := "t.tmpl:2: .values.nope has no value"; err == nil || err.Error() != want {
		t.Errorf("got %v, want %s", err, want)
	}
}

func TestSyntaxError(t *testing.T) {
	fails(t, "a\n{{ if }}{{ end }}", nil, nil, "dir/t.tmpl:2: ", "missing value for if")
}

func TestSameNameTwice(t *testing.T) {
	a, b := secrets("one", map[string]string{"key": secret}), secrets("two", map[string]string{"key": secret})
	fails(t, "", []*policy.ResolvedBinding{a}, []*document.Values{values("v.yaml", map[string]any{"key": secret})}, "one.yaml", "v.yaml", "key")
	fails(t, "", []*policy.ResolvedBinding{a, b}, nil, "one.yaml", "two.yaml", "key")
}

func TestPartialBinding(t *testing.T) {
	b := access("crm", "rap-crm-placeholder", nil)
	b.Open = []policy.Variable{{Name: "username"}}
	fails(t, "", []*policy.ResolvedBinding{b}, nil, "crm.yaml", "username", "partial")
}

func TestPlaceholders(t *testing.T) {
	for name, tt := range map[string]struct {
		a, b string
		ok   bool
	}{
		"different":   {"rap-a-placeholder", "rap-b-placeholder", true},
		"prefix":      {"rap-a", "rap-a-b", false},
		"other order": {"x-rap-a-x", "rap-a", false},
		"equal":       {"rap-a", "rap-a", false},
	} {
		t.Run(name, func(t *testing.T) {
			bindings := []*policy.ResolvedBinding{access("first", tt.a, nil), access("second", tt.b, nil)}
			if !tt.ok {
				fails(t, "", bindings, nil, "first", "second", "parameters.placeholder")
			} else if _, err := render.Render("t", "", bindings, nil); err != nil {
				t.Error(err)
			}
		})
	}
	// A placeholder that a secret feeds is not shown either.
	a := access("first", secret, nil)
	a.Parameters[1].Secret = true
	fails(t, "", []*policy.ResolvedBinding{a, access("second", secret+"x", nil)}, nil, "first", "second")
}

func TestTemplateCannotChangeItsInput(t *testing.T) {
	meta := map[string]any{"nested": map[string]any{"a": "b"}, "list": []any{map[string]any{"a": "b"}}}
	bindings := []*policy.ResolvedBinding{access("a", "p", meta)}
	const text = `{{ range .bindings }}{{ $_ := set .metadata.nested "a" "x" }}{{ $_ := set (first .metadata.list) "a" "x" }}{{ end }}`
	if _, err := render.Render("t", text, bindings, nil); err != nil {
		t.Fatal(err)
	}
	if meta["nested"].(map[string]any)["a"] != "b" || meta["list"].([]any)[0].(map[string]any)["a"] != "b" {
		t.Errorf("metadata changed: %v", meta)
	}
}
