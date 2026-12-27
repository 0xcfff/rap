// Package resolve reads the values behind pointers: env://, file:// and the
// external commands of rap.yaml.
package resolve

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// The built-in schemes. External resolvers cannot replace them.
const (
	schemeEnv  = "env"
	schemeFile = "file"
)

// Registry knows all resolvers of a run and remembers what it has read, so
// each pointer is read once. It is safe for concurrent use.
type Registry struct {
	external  map[string]document.ExternalResolver
	lookupEnv func(string) (string, bool)

	mu    sync.Mutex
	reads map[target]*read
}

// target is what a pointer points to. For a file, rest is the path from the
// current folder, so equal pointers in different folders are different targets.
type target struct{ scheme, rest string }

// read is one read, running or finished. The other fields are set before done
// is closed.
type read struct {
	done      chan struct{}
	value     string
	err       error
	abandoned bool // its caller was cancelled: says nothing about the pointer
}

// New returns a registry with the built-in resolvers and the external ones,
// given by scheme. A nil lookupEnv means os.LookupEnv.
func New(external map[string]document.ExternalResolver, lookupEnv func(string) (string, bool)) *Registry {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	return &Registry{external: external, lookupEnv: lookupEnv, reads: map[target]*read{}}
}

// IsPointer reports whether value starts with the scheme of a known resolver.
func (r *Registry) IsPointer(value string) bool {
	_, ok := r.parse(value)
	return ok
}

func (r *Registry) parse(value string) (target, bool) {
	scheme, rest, ok := strings.Cut(value, "://")
	if !ok {
		return target{}, false
	}
	_, external := r.external[scheme]
	return target{scheme, rest}, external || scheme == schemeEnv || scheme == schemeFile
}

// Read returns the value behind pointer. file is the file that contains the
// pointer; relative paths start at its folder. Errors name the pointer, never
// the value. An empty value is an error.
func (r *Registry) Read(ctx context.Context, pointer, file string) (string, error) {
	t, ok := r.parse(pointer)
	if !ok {
		// Do not quote it: it may be a secret in the wrong place.
		return "", errors.New("not a pointer of a known resolver")
	}
	if t.scheme == schemeFile && t.rest != "" {
		if !filepath.IsAbs(t.rest) {
			t.rest = filepath.Join(filepath.Dir(file), t.rest)
		}
		t.rest = filepath.Clean(t.rest)
	}
	value, err := r.once(ctx, t)
	if err != nil {
		return "", fmt.Errorf("%s: %w", pointer, err)
	}
	return value, nil
}

// once loads t, or returns the result of an earlier or running load. Failures
// are remembered too, except when the caller that ran the load was cancelled:
// then one of the waiting callers takes over.
func (r *Registry) once(ctx context.Context, t target) (string, error) {
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		r.mu.Lock()
		current, found := r.reads[t]
		if !found {
			current = &read{done: make(chan struct{})}
			r.reads[t] = current
		}
		r.mu.Unlock()

		if !found {
			current.value, current.err = r.load(ctx, t)
			if current.err != nil && ctx.Err() != nil {
				current.abandoned = true
				r.mu.Lock()
				delete(r.reads, t)
				r.mu.Unlock()
			}
			close(current.done)
			return current.value, current.err
		}

		select {
		case <-current.done:
			if !current.abandoned {
				return current.value, current.err
			}
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}

func (r *Registry) load(ctx context.Context, t target) (string, error) {
	var (
		value string
		err   error
	)
	switch t.scheme {
	case schemeEnv:
		value, err = r.readEnv(t.rest)
	case schemeFile:
		value, err = readFile(t.rest)
	default:
		return "", diag.NotImplemented("external resolvers")
	}
	if err == nil && value == "" {
		err = errors.New("the value is empty")
	}
	if err != nil {
		return "", err
	}
	return value, nil
}

func (r *Registry) readEnv(name string) (string, error) {
	if name == "" {
		return "", errors.New("no variable name")
	}
	value, ok := r.lookupEnv(name)
	if !ok {
		return "", errors.New("the environment variable is not set")
	}
	return value, nil
}

func readFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("no path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		reason := err
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			reason = pathErr.Err
		}
		return "", fmt.Errorf("cannot read %s: %w", path, reason)
	}
	return trimLineBreak(string(data)), nil
}

// trimLineBreak removes one final line break, which editors and commands add.
func trimLineBreak(s string) string {
	if t, ok := strings.CutSuffix(s, "\r\n"); ok {
		return t
	}
	return strings.TrimSuffix(s, "\n")
}
