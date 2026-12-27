//go:build unix

package resolve_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/resolve"
)

const secret = "s3cret-value" // what the scripts print

// withScript returns a registry whose scheme "x" runs a script of testdata.
func withScript(t *testing.T, script string, timeout time.Duration) *resolve.Registry {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("../../testdata/resolve", script))
	if err != nil {
		t.Fatal(err)
	}
	return resolve.New(map[string]document.ExternalResolver{"x": {Command: path, Timeout: timeout}}, nil)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// waitFor waits until the file exists.
func waitFor(t *testing.T, path string) {
	t.Helper()
	for range 500 {
		if exists(path) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s was not created", path)
}

func calls(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "\n")
}

func TestCommandGetsPointerAsOnlyArgument(t *testing.T) {
	t.Parallel()
	r := withScript(t, "args.sh", 0)
	marker := filepath.Join(t.TempDir(), "marker")
	for _, pointer := range []string{
		"x://Group/Entry",
		"x://",
		"x://My Group/An  Entry ",
		"x://a&b;c|d>e<f",
		"x://a; touch " + marker,
		"x://$(touch " + marker + ")`touch " + marker + "`",
		`x://"double" 'single' \back $HOME * ?`,
		"x://line\nbreak",
	} {
		got, err := r.Read(context.Background(), pointer, "b.yaml")
		if want := "1[" + pointer + "]"; err != nil || got != want {
			t.Errorf("got %q, %v, want %q", got, err, want)
		}
	}
	if exists(marker) {
		t.Error("a shell has run a part of the pointer")
	}
}

func TestCommandLineIsNotSplit(t *testing.T) {
	t.Parallel()
	r := resolve.New(map[string]document.ExternalResolver{"x": {Command: "echo hello"}}, nil)
	_, err := r.Read(context.Background(), "x://a", "b.yaml")
	wantError(t, err, "", "x://a", "echo hello")
}

func TestCommandOutputLosesOneLineBreak(t *testing.T) {
	t.Parallel()
	got, err := withScript(t, "lines.sh", 0).Read(context.Background(), "x://a", "b.yaml")
	if want := "one\ntwo\n"; err != nil || got != want {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
}

func TestCommandWithoutValue(t *testing.T) {
	t.Parallel()
	_, err := withScript(t, "empty.sh", 0).Read(context.Background(), "x://a", "b.yaml")
	wantError(t, err, "", "x://a", "empty")
}

func TestCommandFails(t *testing.T) {
	t.Parallel()
	_, err := withScript(t, "fail.sh", 0).Read(context.Background(), "x://a", "b.yaml")
	wantError(t, err, secret, "x://a", "fail.sh", "exit status 3", "entry not found\nis the store open?")
}

func TestCommandIsMissing(t *testing.T) {
	t.Parallel()
	_, err := withScript(t, "no-such.sh", 0).Read(context.Background(), "x://a", "b.yaml")
	wantError(t, err, "", "x://a", "no-such.sh")
}

func TestCommandTimeoutEndsChildren(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	start := time.Now()
	_, err := withScript(t, "hang.sh", time.Second).Read(context.Background(), "x://"+dir, "b.yaml")
	wantError(t, err, secret, "x://"+dir, "hang.sh", "1s", "waiting for the store")
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
	if !exists(filepath.Join(dir, "started")) {
		t.Fatal("the child has not started")
	}
	time.Sleep(2500 * time.Millisecond)
	if exists(filepath.Join(dir, "survived")) {
		t.Error("the child has survived")
	}
}

func TestCommandTimeoutWithOutputHeldOpen(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid")
	}
	start := time.Now()
	_, err := withScript(t, "detach.sh", 300*time.Millisecond).Read(context.Background(), "x://a", "b.yaml")
	wantError(t, err, "", "x://a", "300ms")
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
}

// The output may be incomplete then, so it is not used.
func TestCommandLeavesChildWithOutput(t *testing.T) {
	t.Parallel()
	start := time.Now()
	_, err := withScript(t, "leave.sh", 0).Read(context.Background(), "x://a", "b.yaml")
	wantError(t, err, secret, "x://a", "leave.sh", "output open")
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestCommandIsCancelled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for !exists(filepath.Join(dir, "started")) && ctx.Err() == nil {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
	}()
	_, err := withScript(t, "hang.sh", 20*time.Second).Read(ctx, "x://"+dir, "b.yaml")
	wantError(t, err, secret, "x://"+dir)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	time.Sleep(2500 * time.Millisecond)
	if exists(filepath.Join(dir, "survived")) {
		t.Error("the child has survived")
	}
}

func TestCommandRunsOnce(t *testing.T) {
	t.Parallel()
	log := filepath.Join(t.TempDir(), "calls")
	r := withScript(t, "count.sh", 0)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if got, err := r.Read(context.Background(), "x://"+log, "b.yaml"); err != nil || got != secret {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
	wg.Wait()
	if got, err := r.Read(context.Background(), "x://"+log, "other/b.yaml"); err != nil || got != secret {
		t.Errorf("got %q, %v", got, err)
	}
	if n := calls(t, log); n != 1 {
		t.Errorf("the command ran %d times", n)
	}
}

func TestFailingCommandRunsOnce(t *testing.T) {
	t.Parallel()
	log := filepath.Join(t.TempDir(), "calls")
	r := withScript(t, "count-fail.sh", 0)
	for range 2 {
		_, err := r.Read(context.Background(), "x://"+log, "b.yaml")
		wantError(t, err, "", "exit status 1")
	}
	if n := calls(t, log); n != 1 {
		t.Errorf("the command ran %d times", n)
	}
}

// A caller that gives up must not take the value away from the others.
func TestCancelledCallerDoesNotAffectOthers(t *testing.T) {
	t.Parallel()
	log := filepath.Join(t.TempDir(), "calls")
	r := withScript(t, "count.sh", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	wg.Go(func() {
		if _, err := r.Read(ctx, "x://"+log, "b.yaml"); !errors.Is(err, context.Canceled) {
			t.Errorf("got %v, want context.Canceled", err)
		}
	})
	waitFor(t, log)
	wg.Go(func() {
		if got, err := r.Read(context.Background(), "x://"+log, "b.yaml"); err != nil || got != secret {
			t.Errorf("got %q, %v", got, err)
		}
	})
	cancel()
	wg.Wait()
}

// A waiting caller can give up while another one reads.
func TestWaitingCallerIsCancelled(t *testing.T) {
	t.Parallel()
	log := filepath.Join(t.TempDir(), "calls")
	r := withScript(t, "count.sh", 0)
	var wg sync.WaitGroup
	wg.Go(func() {
		if got, err := r.Read(context.Background(), "x://"+log, "b.yaml"); err != nil || got != secret {
			t.Errorf("got %q, %v", got, err)
		}
	})
	waitFor(t, log)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := r.Read(ctx, "x://"+log, "b.yaml"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want context.DeadlineExceeded", err)
	}
	wg.Wait()
	if n := calls(t, log); n != 1 {
		t.Errorf("the command ran %d times", n)
	}
}
