package document_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

const bindingHead = "apiVersion: rap/v1\nkind: PolicyBinding\n"

// write puts files into a new folder, makes it the current one, and so keeps
// the paths in errors short.
func write(t *testing.T, files map[string]string) {
	t.Helper()
	t.Chdir(t.TempDir())
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadBindingsFromFolder(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "documents", "agent")
	got, err := document.LoadBindings([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	list, several := filepath.Join(dir, "10-list.yaml"), filepath.Join(dir, "20-several.yml")
	for i, want := range []string{
		list + ":7: bindings[0].parameters.token: bad",
		list + ":8: bindings[1].parameters.token: bad",
		several + ":7: parameters.token: bad",
		several + ":14: parameters.token: bad",
	} {
		if i >= len(got) {
			break
		}
		if msg := got[i].Source.Errorf("parameters.token", "bad").Error(); msg != want {
			t.Errorf("position %q, want %q", msg, want)
		}
		got[i].Source = diag.Source{}
	}
	if want := []document.Binding{
		{ID: "telegram", Policy: "std.telegram.bot@v1.0.0", Parameters: map[string]any{"token": "env://TELEGRAM_BOT_TOKEN"}},
		{ID: "crm", Policy: "./crm.yaml", Partial: true, Metadata: map[string]any{"envName": "CRM_TOKEN"}},
		{ID: "git", Policy: "core.http.bearer", Parameters: map[string]any{"token": "file://git-token", "hosts": []any{"git.example.com"}}},
		{ID: "extra", Policy: "core.render.secrets", Parameters: map[string]any{"session-key": "env://SESSION_KEY"}},
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestSingleFileAndListAreEqual(t *testing.T) {
	const fields = "id: telegram\npolicy: ./p.yaml\nresolve: partial\nparameters:\n  token: env://T\n  rules: [{ host: a }]\nmetadata: { a: [1] }\n"
	write(t, map[string]string{
		"single.yaml": bindingHead + fields,
		"list.yaml": "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n  - " +
			strings.ReplaceAll(strings.TrimSpace(fields), "\n", "\n    ") + "\n",
	})
	var results [][]document.Binding
	for _, file := range []string{"single.yaml", "list.yaml"} {
		b, err := document.LoadBindings([]string{file})
		if err != nil {
			t.Fatal(err)
		}
		if len(b) != 1 || b[0].Source.File != file {
			t.Fatalf("%s gives %+v", file, b)
		}
		b[0].Source = diag.Source{}
		results = append(results, b)
	}
	if !reflect.DeepEqual(results[0], results[1]) {
		t.Errorf("single: %+v\nlist:   %+v", results[0], results[1])
	}
}

func TestLoadBindingsKeepsOrderOfPaths(t *testing.T) {
	write(t, map[string]string{
		"z.yaml":   bindingHead + "id: z\npolicy: x\n",
		"d/b.yaml": bindingHead + "id: b\npolicy: x\n",
		"d/a.yaml": bindingHead + "id: a\npolicy: x\n",
	})
	if err := os.Symlink("../z.yaml", "d/link.txt"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("d/folder.yaml", 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := document.LoadBindings([]string{"z.yaml", "d"})
	if err != nil {
		t.Fatal(err)
	}
	var ids string
	for _, b := range got {
		ids += b.ID
	}
	if ids != "zab" {
		t.Errorf("order %q", ids)
	}
}

func TestLoadBindingsErrors(t *testing.T) {
	const (
		idSyntax = "must be lowercase letters, digits and hyphens, starting with a letter"
		list     = "apiVersion: rap/v1\nkind: PolicyBindings\n"
		good     = bindingHead + "id: a\npolicy: x\n"
	)
	for name, tc := range map[string]struct {
		in   string
		want []string
	}{
		"empty":            {"", []string{"d/b.yaml: is empty"}},
		"foreign":          {"apiVersion: v1\nkind: Secret\n", []string{"d/b.yaml:1: apiVersion: must be rap/v1"}},
		"unknown kind":     {"apiVersion: rap/v1\nkind: Binding\n", []string{"d/b.yaml:2: kind: is not a kind of rap/v1"}},
		"built-in kind":    {"apiVersion: rap/v1\nkind: RenderSecretsPolicy\n", []string{"d/b.yaml:2: kind: is only for the built-in core.render.secrets"}},
		"nothing given":    {bindingHead, []string{"d/b.yaml:1: id: is required", "d/b.yaml:1: policy: is required"}},
		"unknown field":    {good + "extends: x\n", []string{"d/b.yaml:5: extends: unknown field"}},
		"upper-case id":    {bindingHead + "id: Telegram\npolicy: x\n", []string{"d/b.yaml:3: id: " + idSyntax}},
		"id with digit":    {bindingHead + "id: 1a\npolicy: x\n", []string{"d/b.yaml:3: id: " + idSyntax}},
		"id with newline":  {bindingHead + "id: \"a\\n\"\npolicy: x\n", []string{"d/b.yaml:3: id: " + idSyntax}},
		"id type":          {bindingHead + "id: 1\npolicy: x\n", []string{"d/b.yaml:3: id: must be a string"}},
		"resolve none":     {good + "resolve: none\n", []string{"d/b.yaml:5: resolve: must be full or partial"}},
		"resolve null":     {good + "resolve:\n", []string{"d/b.yaml:5: resolve: must be full or partial"}},
		"resolve type":     {good + "resolve: true\n", []string{"d/b.yaml:5: resolve: must be full or partial"}},
		"parameters type":  {good + "parameters: " + secret + "\n", []string{"d/b.yaml:5: parameters: must be a map"}},
		"metadata type":    {good + "metadata: [a]\n", []string{"d/b.yaml:5: metadata: must be a map"}},
		"missing space":    {good + "parameters: {token:" + secret + "}\n", []string{"d/b.yaml:5: parameters: has a key without a value; a space may be missing after a colon"}},
		"no list":          {list, []string{"d/b.yaml:1: bindings: is required"}},
		"list type":        {list + "bindings: { id: a }\n", []string{"d/b.yaml:3: bindings: must be a list"}},
		"entry type":       {list + "bindings:\n  - " + secret + "\n", []string{"d/b.yaml:4: bindings[0]: must be a map"}},
		"entry fields":     {list + "bindings:\n  - id: a\n    policy: x\n    kind: PolicyBinding\n  - id: b\n", []string{"d/b.yaml:6: bindings[0].kind: unknown field", "d/b.yaml:7: bindings[1].policy: is required"}},
		"list field":       {list + "bindings: []\nid: a\n", []string{"d/b.yaml:4: id: unknown field"}},
		"same id in list":  {list + "bindings:\n  - { id: a, policy: x }\n  - { id: a, policy: y }\n", []string{"d/b.yaml:5: bindings[1].id: is already used at d/b.yaml:4"}},
		"same id in file":  {good + "---\n" + good, []string{"d/b.yaml:8: id: is already used at d/b.yaml:3"}},
		"policy, wrong":    {policyHead, []string{"d/b.yaml:1: extends: is required"}},
		"policy and more":  {good + "---\n" + policyHead + "extends: x\n", []string{"d/b.yaml:6: holds more than one document; a policy file holds exactly one policy"}},
		"config, wrong":    {configHead + "x: 1\n", []string{"d/b.yaml:3: x: unknown field"}},
		"several problems": {bindingHead + "id: A\npolicy: x\n---\n" + bindingHead + "id: b\n", []string{"d/b.yaml:3: id: " + idSyntax, "d/b.yaml:6: policy: is required"}},
	} {
		t.Run(name, func(t *testing.T) {
			write(t, map[string]string{"d/b.yaml": tc.in})
			got, err := document.LoadBindings([]string{"d"})
			checkError(t, err, tc.want...)
			if got != nil {
				t.Error("bindings are returned with the error")
			}
		})
	}
}

func TestLoadBindingsErrorsOverFiles(t *testing.T) {
	write(t, map[string]string{
		"base/a.yaml":  bindingHead + "id: a\npolicy: x\n",
		"agent/a.yaml": "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n  - id: a\n    policy: y\n",
		"agent/b.yaml": "a: [" + secret,
		"agent/c.yaml": bindingHead + "id: c\n",
		"policy.yaml":  policyHead + "extends: x\n",
	})
	_, err := document.LoadBindings([]string{"base", "agent", "missing", "policy.yaml"})
	checkError(t, err,
		"agent/a.yaml:4: bindings[0].id: is already used at base/a.yaml:3",
		"agent/b.yaml: not valid YAML, near line 1",
		"agent/c.yaml:1: policy: is required",
		"missing: no such file or directory",
		"policy.yaml: holds no PolicyBinding or PolicyBindings",
	)
}

func TestProfilesInFolderAreLeftOut(t *testing.T) {
	write(t, map[string]string{"d/p.yaml": "apiVersion: rap/v1\nkind: ResourceAccessProfile\nbindings: []\n"})
	if got, err := document.LoadBindings([]string{"d"}); err != nil || len(got) != 0 {
		t.Errorf("got %v, %v", got, err)
	}
}
