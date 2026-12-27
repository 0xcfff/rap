// Package resolve reads the values behind pointers: env://, file:// and the
// external commands of rap.yaml.
package resolve

import (
	"context"
	"os"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// Registry knows all resolvers of a run and remembers what it has read, so
// each pointer is read once. It is safe for concurrent use.
type Registry struct {
	external  map[string]document.ExternalResolver
	lookupEnv func(string) (string, bool)
}

// New returns a registry with the built-in resolvers and the external ones,
// given by scheme. A nil lookupEnv means os.LookupEnv.
func New(external map[string]document.ExternalResolver, lookupEnv func(string) (string, bool)) *Registry {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	return &Registry{external: external, lookupEnv: lookupEnv}
}

// IsPointer reports whether value starts with the scheme of a known resolver.
func (r *Registry) IsPointer(value string) bool {
	return false // A5
}

// Read returns the value behind pointer. file is the file that contains the
// pointer; relative paths start at its folder. Errors name the pointer, never
// the value.
func (r *Registry) Read(ctx context.Context, pointer, file string) (string, error) {
	return "", diag.NotImplemented("reading pointers")
}
