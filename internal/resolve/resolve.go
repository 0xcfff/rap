// Package resolve reads the values behind pointers: env://, file:// and the
// external commands of the settings.
package resolve

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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

var scheme = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)

// LooksLikePointer reports whether value starts with something like a scheme,
// whether there is a resolver for it or not.
func LooksLikePointer(value string) bool { return scheme.MatchString(value) }

// connectionSchemes are those of URLs and connection strings that can be a
// secret themselves. One with a suffix, such as postgresql+psycopg or
// mongodb+srv, counts as the part before the plus sign.
var connectionSchemes = map[string]bool{
	"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "ftps": true, "sftp": true, "ssh": true, "git": true,
	"tcp": true, "udp": true, "tls": true, "ssl": true, "unix": true, "socks5": true, "socks5h": true,
	"postgres": true, "postgresql": true, "mysql": true, "mariadb": true, "sqlserver": true, "mssql": true, "oracle": true,
	"sqlite": true, "cockroachdb": true, "clickhouse": true, "cassandra": true, "snowflake": true,
	"mongodb": true, "redis": true, "rediss": true, "valkey": true, "valkeys": true, "memcached": true, "neo4j": true, "bolt": true,
	"amqp": true, "amqps": true, "kafka": true, "nats": true, "mqtt": true, "mqtts": true, "pulsar": true,
	"smtp": true, "smtps": true, "imap": true, "imaps": true, "pop3": true, "ldap": true, "ldaps": true,
	"s3": true, "gs": true, "otpauth": true,
}

// UnknownScheme returns the scheme of a value that looks like a pointer without
// a resolver. A connection string looks the same: for one with a well-known
// scheme, and for every other value, it returns "".
func (r *Registry) UnknownScheme(value string) string {
	if r.IsPointer(value) || !LooksLikePointer(value) {
		return ""
	}
	scheme, _, _ := strings.Cut(value, "://")
	if name, _, _ := strings.Cut(scheme, "+"); connectionSchemes[name] {
		return ""
	}
	return scheme
}

func (r *Registry) parse(value string) (target, bool) {
	scheme, rest, ok := strings.Cut(value, "://")
	if !ok {
		return target{}, false
	}
	_, external := r.external[scheme]
	return target{scheme, rest}, external || scheme == schemeEnv || scheme == schemeFile
}

// locate is parse with the path of a file made relative to the current folder.
func (r *Registry) locate(pointer, file string) (target, bool) {
	t, ok := r.parse(pointer)
	if t.scheme == schemeFile && t.rest != "" {
		if !filepath.IsAbs(t.rest) {
			t.rest = filepath.Join(filepath.Dir(file), t.rest)
		}
		t.rest = filepath.Clean(t.rest)
	}
	return t, ok
}

// File returns the file that a file:// pointer names, and false for another
// pointer. The arguments are those of Read.
func (r *Registry) File(pointer, file string) (string, bool) {
	t, ok := r.locate(pointer, file)
	return t.rest, ok && t.scheme == schemeFile && t.rest != ""
}

// Read returns the value behind pointer. file is the file that contains the
// pointer; relative paths start at its folder. Errors name the pointer, never
// the value. An empty value is valid: only a failure to read is an error.
func (r *Registry) Read(ctx context.Context, pointer, file string) (string, error) {
	t, ok := r.locate(pointer, file)
	if !ok {
		// Do not quote it: it may be a secret in the wrong place.
		return "", errors.New("not a pointer of a known resolver")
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
	switch t.scheme {
	case schemeEnv:
		return r.readEnv(t.rest)
	case schemeFile:
		return readFile(t.rest)
	default:
		return runCommand(ctx, r.external[t.scheme], t.scheme+"://"+t.rest)
	}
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
		return "", fmt.Errorf("cannot read %s: %w", path, diag.FileCause(err))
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
