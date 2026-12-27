// Package rap resolves resource access policies: it connects policies, which
// say how a system is accessed, with bindings, which say where the secrets
// are, and renders the result through templates.
//
// The rap command is a thin layer over this package.
package rap

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/render"
	"github.com/0xcfff/rap/internal/resolve"
)

type (
	// Error is a problem in a file, with file, line, field and reason. Use
	// errors.As to get it; several can be joined.
	Error = diag.Error
	// Description says what a policy needs and what it fixes.
	Description = policy.Description
	// Variable is an open variable of a policy.
	Variable = policy.Variable
	// Parameter is a parameter of a core policy with its value.
	Parameter = policy.Parameter
	// ResolvedBinding is a binding resolved to its core policy.
	ResolvedBinding = policy.ResolvedBinding
)

// DefaultConfigFile is used from the current folder, if it exists, when
// Options names no other.
const DefaultConfigFile = "rap.yaml"

// Options are the settings of an Engine. The zero value is ready to use.
type Options struct {
	// ConfigFile is the settings file. If it is given, it must exist.
	ConfigFile string
	// LookupEnv serves env:// pointers. Default: os.LookupEnv.
	LookupEnv func(name string) (string, bool)
}

// Secrets says what Resolve does with pointers.
type Secrets int

const (
	// SkipSecrets reads nothing. Secret values are stand-ins without meaning;
	// use it to check and to show.
	SkipSecrets Secrets = iota
	// FakeSecrets reads nothing and makes up a value for every secret.
	FakeSecrets
	// ReadSecrets calls the resolvers.
	ReadSecrets
)

// Engine does the work of one run. It reads each pointer once.
type Engine struct {
	evaluator *policy.Evaluator
	registry  *resolve.Registry
}

// New returns an Engine.
func New(o Options) (*Engine, error) {
	config, err := readConfig(o.ConfigFile)
	if err != nil {
		return nil, err
	}
	return &Engine{
		evaluator: policy.NewEvaluator(policy.LocalLoader{}),
		registry:  resolve.New(config.Resolvers, o.LookupEnv),
	}, nil
}

func readConfig(file string) (*document.Config, error) {
	optional := file == ""
	if optional {
		file = DefaultConfigFile
	}
	data, err := os.ReadFile(file)
	if optional && errors.Is(err, fs.ErrNotExist) {
		return &document.Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	return document.ReadConfig(file, data)
}

// Describe reports what a policy needs. ref is a reference as in a binding,
// relative to the current folder. set fills variables for a try and, unlike a
// binding, may hold literals for secrets.
func (e *Engine) Describe(ctx context.Context, ref string, set map[string]any) (*Description, error) {
	return e.evaluator.Describe(ctx, ref, set)
}

// Resolve reads the bindings in files and folders and resolves them to their
// core policies. It reports the problems of all bindings, joined.
func (e *Engine) Resolve(ctx context.Context, paths []string, s Secrets) ([]*ResolvedBinding, error) {
	bindings, err := document.LoadBindings(paths)
	if err != nil {
		return nil, err
	}
	var (
		result []*ResolvedBinding
		errs   []error
	)
	for _, b := range bindings {
		r, err := e.evaluator.Evaluate(ctx, b, pointers{e.registry, s})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if s != ReadSecrets {
			hideLiterals(r)
		}
		result = append(result, r)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return result, nil
}

// Render fills the template file with bindings and with values files.
func (e *Engine) Render(ctx context.Context, templateFile string, bindings []*ResolvedBinding, valuesFiles []string) ([]byte, error) {
	text, err := os.ReadFile(templateFile)
	if err != nil {
		return nil, err
	}
	var values []*document.Values
	for _, file := range valuesFiles {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		v, err := document.ReadValues(file, data)
		if err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return render.Render(templateFile, string(text), bindings, values)
}

// pointers implements policy.Pointers for each kind of Secrets.
type pointers struct {
	registry *resolve.Registry
	secrets  Secrets
}

func (p pointers) IsPointer(value string) bool { return p.registry.IsPointer(value) }

func (p pointers) Value(ctx context.Context, ptr policy.Pointer) (any, error) {
	if p.secrets == ReadSecrets {
		return p.registry.Read(ctx, ptr.Text, ptr.File)
	}
	switch ptr.Type {
	case document.Number:
		return 1, nil
	case document.Boolean:
		return true, nil
	default:
		return standIn(ptr.Binding, ptr.Name), nil
	}
}

// hideLiterals replaces the secrets that a core.render.secrets binding holds
// as literals, which never pass through pointers.
func hideLiterals(b *ResolvedBinding) {
	if b.Policy != policy.RenderSecrets {
		return
	}
	for i := range b.Parameters {
		if p := &b.Parameters[i]; p.Pointer == "" {
			p.Value = standIn(b.ID, p.Name)
		}
	}
}

func standIn(binding, name string) string {
	return fmt.Sprintf("fake-%s-%s", binding, name)
}
