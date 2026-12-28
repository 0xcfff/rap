package rap

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// Binding connects a policy to its inputs, as a PolicyBinding in a file does.
// Make one in code, or read files with Engine.LoadBindings; every method takes
// both, also mixed. The methods copy what they need and change nothing in it.
//
// Errors and warnings name a binding from a file by file and line, and one made
// in code by its ID, as in `binding "crm"`, which is then Error.File.
type Binding struct {
	// ID is required: lowercase letters, digits and hyphens, starting with a
	// letter. It is unique in a list.
	ID string
	// Policy is a reference as in a file, such as "./policies/crm.yaml" or
	// "std.telegram.bot@v0.0.1". Required.
	Policy string
	// Parameters are the values for the open variables of the policy: string,
	// bool, every integer type, float64, and slices and maps with string keys of
	// them. A number must be finite. A string that starts with the scheme of a resolver, such as "env://",
	// is a pointer, as in a file. A secret is a pointer or made with Secret.
	Parameters map[string]any
	// Metadata is for templates and readable by everyone. It takes the same
	// types, but no Secret. Nothing in it is a pointer.
	Metadata map[string]any
	// Partial allows variables without a value, for Seal: "resolve: partial".
	Partial bool
	// Dir is the folder in which a local policy and a relative file:// pointer
	// start. Default: the current folder. LoadBindings sets that of the file.
	Dir string

	source diag.Source // of the file; empty for a binding made in code
}

// SecretValue is what Secret returns.
type SecretValue = document.SecretValue

// Secret marks a value in Binding.Parameters as a secret. It is used as it is,
// also if it looks like a pointer, and is accepted only for a variable that is
// secret in the policy. Package fmt, log/slog, JSON, YAML and the errors of this
// package show it as "<secret>". It takes the types of Binding.Parameters and
// copies them. A number must be finite. The names in a map are encrypted too, but
// Seal does not look for them in the readable part of a profile, as they are
// usually words such as "password": do not use a secret as a name.
//
// It protects against printing by accident. The secret itself is in memory, and
// in what Resolve with ReadSecrets, Render and Unseal return.
func Secret(value any) SecretValue { return document.NewSecret(value) }

// LoadBindings reads the bindings in files and folders, in order. Folders are
// not searched recursively. An ID used twice is an error. Options.Warn is called
// for a folder or list without bindings.
func (e *Engine) LoadBindings(paths []string) ([]Binding, error) {
	loaded, err := document.LoadBindings(paths, e.warn)
	if err != nil {
		return nil, err
	}
	var bindings []Binding
	for _, b := range loaded {
		bindings = append(bindings, Binding{
			ID: b.ID, Policy: b.Policy, Parameters: b.Parameters, Metadata: b.Metadata, Partial: b.Partial,
			Dir: filepath.Dir(b.Base), source: b.Source,
		})
	}
	return bindings, nil
}

// documents checks the bindings and copies them into the form of the other
// packages.
func documents(bindings []Binding) ([]document.Binding, error) {
	var (
		r    []document.Binding
		errs []error
		seen = map[string]string{} // ID to the place of its binding
	)
	for i, b := range bindings {
		src, place := b.source, "at "+b.source.Position()
		if src.File == "" {
			place = fmt.Sprintf("by bindings[%d]", i)
			src = diag.Source{File: fmt.Sprintf("bindings[%d]", i), InCode: true}
			if document.CheckBindingID(b.ID) == nil {
				src.File = fmt.Sprintf("binding %q", b.ID)
			}
		}
		if err := document.CheckBindingID(b.ID); err != nil {
			errs = append(errs, src.Errorf("id", "%v", err))
		} else if first, ok := seen[b.ID]; ok {
			errs = append(errs, src.Errorf("id", "is already used %s", first))
		} else {
			seen[b.ID] = place
		}
		if b.Policy == "" {
			errs = append(errs, src.Errorf("policy", "is required"))
		}
		parameters, err := document.Parameters(src, b.Parameters)
		errs = append(errs, err)
		metadata, err := document.Metadata(src, b.Metadata)
		errs = append(errs, err)
		r = append(r, document.Binding{
			Source: src, ID: b.ID, Policy: b.Policy, Parameters: parameters, Metadata: metadata, Partial: b.Partial,
			Base: filepath.Join(b.Dir, "bindings"), // only its folder counts
		})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return r, nil
}
