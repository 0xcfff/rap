package cli

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
)

// run executes the command in-process.
func run(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = Run(context.Background(), Invocation{
		Args: args, Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errs,
	})
	return code, out.String(), errs.String()
}

func TestVersion(t *testing.T) {
	code, stdout, stderr := run(t, "", "version")
	if code != 0 || stderr != "" {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	if !strings.HasPrefix(stdout, "rap ") || !strings.HasSuffix(stdout, "\nformat rap/v1\n") {
		t.Errorf("stdout %q", stdout)
	}
}

func TestWrongUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"nonsense"}, {"version", "--nonsense"}, {"version", "extra"}} {
		code, stdout, stderr := run(t, "", args...)
		if code != 2 || stdout != "" || stderr == "" {
			t.Errorf("%q: exit code %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
}

func TestParseFlagsAfterPositional(t *testing.T) {
	fs := newFlags("test")
	set := fs.String("set", "", "")
	got, err := parseFlags(&Invocation{}, fs, []string{"a", "--set", "x=1", "b", "--", "--c", "d"})
	if err != nil || *set != "x=1" || !slices.Equal(got, []string{"a", "b", "--c", "d"}) {
		t.Errorf("got %q, set %q, err %v", got, *set, err)
	}
}
