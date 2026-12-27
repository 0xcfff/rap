package document_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/0xcfff/rap/internal/document"
)

const configHead = "apiVersion: rap/v1\nkind: Config\n"

func TestReadConfig(t *testing.T) {
	c, err := document.ReadConfig("rap.yaml", []byte(configHead+`sources:
  acme: github.com/acme/infra//access/policies
resolvers:
  kpx:
    command: /usr/local/bin/resolve-kpx
    timeout: 15s
  op: { command: resolve-op }
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"acme": "github.com/acme/infra//access/policies"}; !reflect.DeepEqual(c.Sources, want) {
		t.Errorf("Sources = %v", c.Sources)
	}
	if want := map[string]document.ExternalResolver{
		"kpx": {Command: "/usr/local/bin/resolve-kpx", Timeout: 15 * time.Second},
		"op":  {Command: "resolve-op"},
	}; !reflect.DeepEqual(c.Resolvers, want) {
		t.Errorf("Resolvers = %v", c.Resolvers)
	}
	if got := c.Source.Errorf("resolvers.kpx.command", "bad").Error(); got != "rap.yaml:7: resolvers.kpx.command: bad" {
		t.Error(got)
	}

	if _, err := document.ReadConfig("rap.yaml", []byte(configHead+"sources:\nresolvers:\n")); err != nil {
		t.Errorf("without entries: %v", err)
	}
}

func TestReadConfigErrors(t *testing.T) {
	const (
		scheme  = "must be the scheme alone, such as kpx: lowercase letters, digits, '+', '-' and '.', starting with a letter"
		timeout = "must be a positive duration with a unit, such as 15s"
		source  = "must be a repository and a folder, such as github.com/acme/infra//policies, without a version"
	)
	resolver := func(s string) string { return configHead + "resolvers:\n  kpx: " + s + "\n" }
	for name, tc := range map[string]struct {
		in   string
		want []string
	}{
		"empty":             {"", []string{"rap.yaml: is empty"}},
		"other kind":        {policyHead, []string{"rap.yaml:2: kind: must be Config"}},
		"two documents":     {configHead + "---\n" + configHead, []string{"rap.yaml:4: holds more than one document; only one is allowed"}},
		"unknown field":     {configHead + "source: {}\n", []string{"rap.yaml:3: source: unknown field"}},
		"sources type":      {configHead + "sources: [a]\n", []string{"rap.yaml:3: sources: must be a map"}},
		"core":              {configHead + "sources:\n  core: github.com/a/b//c\n", []string{"rap.yaml:4: sources.core: is built in and cannot be redefined"}},
		"std":               {configHead + "sources:\n  std: github.com/a/b//c\n", []string{"rap.yaml:4: sources.std: is built in and cannot be redefined"}},
		"dotted prefix":     {configHead + "sources:\n  a.b: github.com/a/b//c\n", []string{"rap.yaml:4: sources: has a field with a wrong name"}},
		"source type":       {configHead + "sources:\n  a: { url: x }\n", []string{"rap.yaml:4: sources.a: must be a string"}},
		"source null":       {configHead + "sources:\n  a:\n", []string{"rap.yaml:4: sources.a: is required"}},
		"source, no folder": {configHead + "sources:\n  a: github.com/a/" + secret + "\n", []string{"rap.yaml:4: sources.a: " + source}},
		"source, URL":       {configHead + "sources:\n  a: https://github.com/a/b\n", []string{"rap.yaml:4: sources.a: " + source}},
		"source, version":   {configHead + "sources:\n  a: github.com/a/b//c@v1.0.0\n", []string{"rap.yaml:4: sources.a: " + source}},
		"resolver type":     {resolver(secret), []string{"rap.yaml:4: resolvers.kpx: must be a map"}},
		"resolver field":    {resolver("{ command: x, args: [a] }"), []string{"rap.yaml:4: resolvers.kpx.args: unknown field"}},
		"no command":        {resolver("{ timeout: 1s }"), []string{"rap.yaml:4: resolvers.kpx.command: is required"}},
		"empty resolver":    {resolver(""), []string{"rap.yaml:4: resolvers.kpx.command: is required"}},
		"command list":      {resolver("{ command: [a, b] }"), []string{"rap.yaml:4: resolvers.kpx.command: must be a string"}},
		"no unit":           {resolver("{ command: x, timeout: 15 }"), []string{"rap.yaml:4: resolvers.kpx.timeout: " + timeout}},
		"bad timeout":       {resolver("{ command: x, timeout: " + secret + " }"), []string{"rap.yaml:4: resolvers.kpx.timeout: " + timeout}},
		"zero timeout":      {resolver("{ command: x, timeout: 0s }"), []string{"rap.yaml:4: resolvers.kpx.timeout: " + timeout}},
		"negative timeout":  {resolver("{ command: x, timeout: -1s }"), []string{"rap.yaml:4: resolvers.kpx.timeout: " + timeout}},
		"env":               {configHead + "resolvers:\n  env: { command: x }\n", []string{"rap.yaml:4: resolvers.env: is built in and cannot be redefined"}},
		"file":              {configHead + "resolvers:\n  file: { command: x }\n", []string{"rap.yaml:4: resolvers.file: is built in and cannot be redefined"}},
		"scheme with digit": {configHead + "resolvers:\n  1p: { command: x }\n", []string{"rap.yaml:4: resolvers: has a field with a wrong name"}},
		"scheme with _":     {configHead + "resolvers:\n  k_x: { command: x }\n", []string{"rap.yaml:4: resolvers.k_x: " + scheme}},
		"scheme with ://":   {configHead + "resolvers:\n  kpx://: { command: x }\n", []string{"rap.yaml:4: resolvers: has a field with a wrong name"}},
		"upper-case scheme": {configHead + "resolvers:\n  KPX: { command: x }\n", []string{"rap.yaml:4: resolvers.KPX: " + scheme}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := document.ReadConfig("rap.yaml", []byte(tc.in))
			checkError(t, err, tc.want...)
		})
	}
}

func TestReadValues(t *testing.T) {
	v, err := document.ReadValues("v.yaml", []byte("name: agent\nports: [80, 443]\nnested: { on: true, none: }\nurl: env://NAME\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]any{
		"name":   "agent",
		"ports":  []any{80, 443},
		"nested": map[string]any{"on": true, "none": nil},
		"url":    "env://NAME",
	}; !reflect.DeepEqual(v.Data, want) {
		t.Errorf("Data = %#v", v.Data)
	}
	if got := v.Source.Errorf("nested.on", "bad").Error(); got != "v.yaml:3: nested.on: bad" {
		t.Error(got)
	}
	if v, err := document.ReadValues("v.yaml", []byte("{}\n")); err != nil || len(v.Data) != 0 {
		t.Errorf("{} gives %v, %v", v, err)
	}
}

func TestReadValuesErrors(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"empty":         {"", "v.yaml: is empty"},
		"list":          {"- " + secret + "\n", "v.yaml:1: must be a map"},
		"two documents": {"a: 1\n---\nb: 1\n", "v.yaml:3: holds more than one document; only one is allowed"},
		"duplicate":     {"a: 1\nb: 2\na: " + secret + "\n", "v.yaml:3: a: is given twice"},
		"number as key": {"ports:\n  80: x\n", "v.yaml:2: ports: has a key that is not a string; put it in quotes"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := document.ReadValues("v.yaml", []byte(tc.in))
			checkError(t, err, tc.want)
		})
	}
}
