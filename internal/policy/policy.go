// Package policy evaluates policy chains: it follows a policy to its core
// policy, applies what every level fixes, seals or passes on, and fills the
// rest from a binding.
package policy

import (
	"context"
	"fmt"
	"io"
	"io/fs"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// RenderSecrets is the core policy that carries secrets for templates and
// gives no access. It cannot be extended.
const RenderSecrets = "core.render.secrets"

// Address identifies a policy file. It is comparable, which is how cycles are
// found. Repository and Commit are empty for a file on this machine.
type Address struct {
	Repository string // e.g. "github.com/acme/infra"
	Commit     string // full commit ID
	Path       string // cleaned; inside Repository, or on this machine
}

// Loader finds the policies that are not built in. The evaluator handles core
// policies itself and never asks for them. Implementations: LocalLoader,
// source.Loader for every form of reference, and CarriedLoader for the policies
// in a profile.
type Loader interface {
	// Load reads the policy that ref names. from is the file that contains
	// ref: local references are relative to it, and a remote file may not use
	// the prefixes of the settings. Errors about ref say only the reason; the
	// evaluator adds the file and field.
	Load(ctx context.Context, ref string, from Address) (*Loaded, error)
}

// Loaded is a policy together with where it was found.
type Loaded struct {
	Address Address
	Policy  *document.Policy
	// Info is set for a file on this machine. It tells whether two paths name the
	// same file.
	Info fs.FileInfo
}

// Pointers gives the evaluator the values behind pointers such as env://NAME.
// What it does decides whether secrets are read, made up or left out.
type Pointers interface {
	// IsPointer reports whether a string starts with a known scheme.
	IsPointer(value string) bool
	// NoResolver explains why a value that looks like a pointer is none. For
	// any other value it returns "". It does not quote the value.
	NoResolver(value string) string
	// Value returns a value for p. A string for a number or boolean variable
	// is converted by the evaluator. A StandIn says that the value was not read.
	Value(ctx context.Context, p Pointer) (any, error)
}

// StandIn is used in place of a value that was not read. The evaluator does not
// check it, alone or as part of a text: only the real value can be wrong.
type StandIn struct{ Value any }

// Pointer is a pointer in a binding and the variable it fills.
type Pointer struct {
	Text    string // e.g. "env://TOKEN"
	File    string // a file in the folder where relative paths start
	Binding string // the binding's ID
	Name    string // the variable
	Type    document.Type
	Secret  bool
	// Given is set for a secret that was given in code, in place of Text. Value
	// returns a StandIn if it must not be used, and anything else to use it.
	Given *Given
}

// Given is a secret as a plain Go value.
type Given struct{ Value any }

// Variable is an open variable: something a binding or a later policy fills.
// Printing one with package fmt never shows the default of a secret.
type Variable struct {
	Name     string
	Type     document.Type
	Secret   bool
	Required bool
	Default  any // if not Required
}

// Format implements fmt.Formatter for every verb.
func (v Variable) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "%s (%s", v.Name, v.Type)
	switch {
	case v.Secret:
		io.WriteString(f, ", secret")
	case !v.Required:
		fmt.Fprintf(f, ", default %v", v.Default)
	}
	if v.Required {
		io.WriteString(f, ", required")
	}
	io.WriteString(f, ")")
}

// Parameter is a parameter of the core policy with its value. Printing one
// with package fmt never shows a secret.
type Parameter struct {
	Name   string
	Value  any
	Secret bool
	// StandIn is set if the value is, or contains as text, a StandIn.
	StandIn bool
	// Expression is set for a secret whose Value is only the expression in the
	// policies, with no value in it yet. It can be shown.
	Expression bool
}

// Format implements fmt.Formatter for every verb.
func (p Parameter) Format(f fmt.State, _ rune) {
	if p.Secret {
		io.WriteString(f, p.Name+"="+document.HiddenSecret)
		return
	}
	fmt.Fprintf(f, "%s=%v", p.Name, p.Value)
}

// Description says what a policy needs and what it fixes. Lists are sorted by
// name.
type Description struct {
	// ID and Title are those of the given policy. The ID of a core policy is its
	// name. Title is empty if there is none.
	ID    string
	Title string
	// Reference is the reference that was described, relative to the current
	// folder if it is a path.
	Reference string
	Chain     []string // references from the given policy to its core policy
	Open      []Variable
	// Fixed are the parameters of the core policy as the policies set them.
	// What depends on open variables or the binding's ID is a text with an
	// expression for each, always written as "{{ .name }}". A parameter that is
	// not here is just the open variable of its own name. So Open and Fixed
	// together say everything about the parameters.
	Fixed []Parameter
	// Unused has a warning for each variable that the policy itself declares and
	// does not use.
	Unused []error

	findings findings // for Warnings
}

// ResolvedBinding is a binding resolved to its core policy.
type ResolvedBinding struct {
	Source       diag.Source
	ID           string
	ResolvedFrom string // the reference in the binding
	Policy       string // the core policy
	// PolicyID and PolicyTitle are those of the policy that ResolvedFrom names.
	// The ID of a core policy is its name. The title is empty if there is none.
	PolicyID    string
	PolicyTitle string
	// Parameters has every parameter of the core policy that has a value,
	// defaults included, sorted by name.
	Parameters []Parameter
	// Open are the variables that the binding leaves open, also those with a
	// default. It is empty unless the binding is partial.
	Open []Variable
	// Fixed is set if Open is not empty. It is what Description.Fixed is for a
	// policy: the parameters without the defaults of Open, which somebody can
	// still replace. What depends on Open is an expression.
	Fixed    []Parameter
	Metadata map[string]any

	findings findings // for Warnings
}

// Evaluator evaluates policies.
type Evaluator struct {
	loader Loader
}

// NewEvaluator returns an evaluator that finds policies with l.
func NewEvaluator(l Loader) *Evaluator {
	return &Evaluator{loader: l}
}
