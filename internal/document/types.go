// Package document reads the YAML files that users write: policies, bindings,
// settings and values files, and reads and writes profiles. It checks
// everything that can be checked by looking at one file; what needs the parent
// policy is checked by package policy.
//
// Values in parameters, defaults and metadata are plain Go values: string,
// bool, int, float64, []any and map[string]any.
package document

import (
	"time"

	"github.com/0xcfff/rap/internal/diag"
)

// APIVersion is the only accepted apiVersion.
const APIVersion = "rap/v1"

// Type is the type of a policy variable.
type Type string

const (
	String  Type = "string"
	Number  Type = "number"
	Boolean Type = "boolean"
	List    Type = "list"
	Object  Type = "object"
)

// Policy is a document of kind ResourceAccessPolicy. Expressions in it are
// still text. ReadPolicy has checked ID, Title and the names in Vars.
type Policy struct {
	Source diag.Source
	// ID names the policy for people and programs. It does not find it, and it is
	// not the "id" of expressions, which is that of the binding.
	ID         string
	Title      string // for people; empty if not given
	Extends    string
	Vars       map[string]Var
	Parameters map[string]any
}

// Var is an entry of a policy's vars.
type Var struct {
	Type       Type // empty if not given
	Default    any  // may contain expressions
	HasDefault bool // tells "default: null" and no default apart
	Secret     bool
}

// Binding is a PolicyBinding or one entry of PolicyBindings.
type Binding struct {
	Source diag.Source
	// Base is a file, which may not exist, in the folder where a local policy and
	// a relative file:// pointer start.
	Base       string
	ID         string
	Policy     string         // the reference as written
	Parameters map[string]any // can have a SecretValue if it was made in code
	Partial    bool           // resolve: partial
	Metadata   map[string]any
}

// Config is a settings file.
type Config struct {
	Source diag.Source
	// LookupPaths are folders with policies, for the search by ID.
	LookupPaths []string
	Sources     map[string]Source           // by prefix
	Resolvers   map[string]ExternalResolver // by scheme, without "://"
	CacheDir    string                      // an absolute path; empty if not given
}

// Source is what a prefix stands for.
type Source struct {
	Address string // repository and folder; empty for Std
	Version string // for the search by ID; empty if not given
}

// ExternalResolver is a command that reads pointers of one scheme.
type ExternalResolver struct {
	Command string
	Timeout time.Duration // 0 if not given
}

// Values is the content of a file given with --values.
type Values struct {
	Source diag.Source
	Data   map[string]any
}
