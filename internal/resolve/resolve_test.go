package resolve_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/resolve"
)

func env(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// wantError checks that err has all parts and does not have the secret.
func wantError(t *testing.T, err error, secret string, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	for _, part := range parts {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not contain %q", err, part)
		}
	}
	if secret != "" && strings.Contains(err.Error(), secret) {
		t.Errorf("error %q contains the secret", err)
	}
}

func TestIsPointer(t *testing.T) {
	r := resolve.New(map[string]document.ExternalResolver{"kpx": {Command: "resolve-kpx"}}, nil)
	for value, want := range map[string]bool{
		"env://TOKEN":            true,
		"file://token.txt":       true,
		"file:///run/token":      true,
		"kpx://Entry/Password":   true,
		"https://example.com":    false,
		"sops://secrets.yaml":    false,
		"env:TOKEN":              false,
		"env":                    false,
		"ENV://TOKEN":            false,
		" env://TOKEN":           false,
		"see env://TOKEN":        false,
		"://x":                   false,
		"":                       false,
		"https://x/?u=env://TOK": false,
	} {
		if got := r.IsPointer(value); got != want {
			t.Errorf("IsPointer(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestReadLiteral(t *testing.T) {
	_, err := resolve.New(nil, nil).Read(context.Background(), "s3cret", "b.yaml")
	wantError(t, err, "s3cret", "not a pointer")
}

func TestReadEnv(t *testing.T) {
	r := resolve.New(nil, env(map[string]string{"TOKEN": "s3cret\n", "EMPTY": ""}))
	// A variable is taken as it is, line break included.
	if got, err := r.Read(context.Background(), "env://TOKEN", "b.yaml"); err != nil || got != "s3cret\n" {
		t.Errorf("got %q, %v", got, err)
	}
	for pointer, reason := range map[string]string{
		"env://MISSING": "not set",
		"env://EMPTY":   "empty",
		"env://":        "no variable name",
	} {
		_, err := r.Read(context.Background(), pointer, "b.yaml")
		wantError(t, err, "", pointer, reason)
	}
}

func TestReadEnvOfProcess(t *testing.T) {
	t.Setenv("RAP_TEST_TOKEN", "s3cret")
	if got, err := resolve.New(nil, nil).Read(context.Background(), "env://RAP_TEST_TOKEN", "b.yaml"); err != nil || got != "s3cret" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	binding := filepath.Join(dir, "bindings", "b.yaml")
	write(t, filepath.Join(dir, "bindings", "token"), "near\n")
	write(t, filepath.Join(dir, "token"), "above\n\n")
	write(t, filepath.Join(dir, "a b&c%20"), "odd name")
	write(t, filepath.Join(dir, "crlf"), "windows\r\n")
	write(t, filepath.Join(dir, "empty"), "\n")

	r := resolve.New(nil, nil)
	for pointer, want := range map[string]string{
		"file://token":                "near",
		"file://./token":              "near",
		"file://../token":             "above\n",
		"file://" + dir + "/token":    "above\n",
		"file://" + dir + "/a b&c%20": "odd name",
		"file://" + dir + "/crlf":     "windows",
	} {
		if got, err := r.Read(context.Background(), pointer, binding); err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", pointer, got, err, want)
		}
	}
	for pointer, reason := range map[string]string{
		"file://missing":  filepath.Join(dir, "bindings", "missing"),
		"file://../empty": "empty",
		"file://..":       "directory",
		"file://":         "no path",
	} {
		_, err := r.Read(context.Background(), pointer, binding)
		wantError(t, err, "", pointer, reason)
	}
}

func TestSameRelativePointerInTwoFolders(t *testing.T) {
	dir := t.TempDir()
	r := resolve.New(nil, nil)
	for _, name := range []string{"one", "two"} {
		write(t, filepath.Join(dir, name, "token"), name)
		got, err := r.Read(context.Background(), "file://token", filepath.Join(dir, name, "b.yaml"))
		if err != nil || got != name {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestFileIsReadOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	r := resolve.New(nil, nil)
	for _, content := range []string{"first", "second"} {
		write(t, path, content)
		if got, err := r.Read(context.Background(), "file://token", path); err != nil || got != "first" {
			t.Errorf("got %q, %v", got, err)
		}
	}
}

func TestBuiltInResolversCannotBeReplaced(t *testing.T) {
	other := document.ExternalResolver{Command: "/nonexistent/other"}
	path := filepath.Join(t.TempDir(), "token")
	write(t, path, "from file")
	r := resolve.New(map[string]document.ExternalResolver{"env": other, "file": other}, env(map[string]string{"A": "from env"}))
	for pointer, want := range map[string]string{"env://A": "from env", "file://" + path: "from file"} {
		if got, err := r.Read(context.Background(), pointer, "b.yaml"); err != nil || got != want {
			t.Errorf("%s: got %q, %v", pointer, got, err)
		}
	}
}
