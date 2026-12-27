// Package rap resolves resource access policies: it connects policies, which
// say how a system is accessed, with bindings, which say where the secrets
// are, and renders the result through templates.
//
// New returns an Engine. Its method Resolve reads bindings and returns them
// with their values, Render fills a template with them, and Seal writes them to
// an encrypted profile for another party. Unseal opens a profile, and
// ResolveProfile returns its bindings for Render. Describe, Resolve with
// SkipSecrets and CheckProfiles check and show without reading a secret.
//
// Problems in files are of type *Error, several of them joined. No error or
// warning contains a secret that was read; the error output of a resolver
// command is shown as it is. The values in a ResolvedBinding and what Render
// and Unseal return do contain secrets.
//
// The rap command is a thin layer over this package. The guides for policies,
// bindings, templates and profiles are in the folder docs/user-guides of the
// repository.
package rap

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/render"
	"github.com/0xcfff/rap/internal/resolve"
	"github.com/0xcfff/rap/internal/source"
)

type (
	// Error is a problem in a file, with the fields File, Line (0 if unknown),
	// Field (such as "bindings[1].parameters.token", empty for the whole file)
	// and Reason. Use errors.As to get it; several can be joined.
	Error = diag.Error
	// Description says what a policy needs and what it fixes. Its fields are
	// Chain, the references from the policy to its core policy; Open, a list of
	// Variable; Fixed, a list of Parameter; and Unused, a warning for each
	// variable that the policy declares and does not use.
	Description = policy.Description
	// Variable is an open variable of a policy, with the fields Name, Type
	// ("string", "number", "boolean", "list" or "object"), Secret, Required and
	// Default.
	Variable = policy.Variable
	// Parameter is a parameter of a core policy, with the fields Name, Value and
	// Secret. Value is a string, bool, int, float64, []any or map[string]any.
	// Printing a Parameter with package fmt shows a secret as "<secret>";
	// printing its Value shows the secret.
	//
	// StandIn is set if Value was not read but made up or left out. Expression
	// is set for a secret whose Value is only the expression in the policies.
	Parameter = policy.Parameter
	// ResolvedBinding is a binding resolved to its core policy. Its fields are
	// ID; ResolvedFrom, the reference in the binding; Policy, the name of the
	// core policy; Parameters, a list of Parameter with every value, defaults
	// included; Metadata; and Source, the file it comes from. For a partial
	// binding Open lists the variables without a value in it, also those with a
	// default, and Fixed the parameters as far as they do not depend on those.
	ResolvedBinding = policy.ResolvedBinding
)

// DefaultConfigFile is used from the current folder, if it exists, when
// Options names no other.
const DefaultConfigFile = "rap.yaml"

// RenderSecrets is the core policy that carries secrets for templates.
const RenderSecrets = policy.RenderSecrets

// Options are the settings of an Engine. The zero value is ready to use.
type Options struct {
	// ConfigFile is the settings file. If it is given, it must exist.
	ConfigFile string
	// Warn, if set, is called with what is not an error but may be a mistake.
	Warn func(message string)
	// LookupEnv serves env:// pointers. Default: os.LookupEnv.
	LookupEnv func(name string) (string, bool)
	// CacheDir holds what is downloaded. Default: rap in the user cache folder.
	CacheDir string
	// Offline forbids downloads: only what is in the cache can be used.
	Offline bool
	// GitEnv has environment variables for git, as NAME=value, on top of those
	// of the process.
	GitEnv []string
}

// Secrets says what Resolve does with pointers.
type Secrets int

const (
	// SkipSecrets reads nothing. A secret becomes "<secret>" and any other
	// value behind a pointer "<env://NAME>", whatever its type; use it to check
	// and to show.
	SkipSecrets Secrets = iota
	// FakeSecrets reads nothing and makes up every secret and every value
	// behind a pointer.
	FakeSecrets
	// ReadSecrets calls the resolvers.
	ReadSecrets
)

// Engine does the work of one run. It reads each pointer once.
type Engine struct {
	evaluator *policy.Evaluator
	registry  *resolve.Registry
	loader    *source.Loader
	store     *git.Store
	warn      func(string)
	inputs    *fileSet
}

// fileSet collects the names of files. It is safe for concurrent use.
type fileSet struct {
	mu    sync.Mutex
	names map[string]bool
}

func (s *fileSet) add(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names == nil {
		s.names = map[string]bool{}
	}
	s.names[name] = true
}

// noteLocal is a policy.Loader that collects the local files it has read.
type noteLocal struct {
	policy.Loader
	files *fileSet
}

func (l noteLocal) Load(ctx context.Context, ref string, from policy.Address) (*policy.Loaded, error) {
	p, err := l.Loader.Load(ctx, ref, from)
	if err == nil && p.Address.Repository == "" {
		l.files.add(p.Address.Path)
	}
	return p, err
}

// InputFiles returns the local files that the bindings and policies used so far
// refer to: policies, and what file:// pointers name, also if it was not read.
// A program that writes a file should not replace one of them, nor a file that
// it named itself.
func (e *Engine) InputFiles() []string {
	e.inputs.mu.Lock()
	defer e.inputs.mu.Unlock()
	return slices.Sorted(maps.Keys(e.inputs.names))
}

// New returns an Engine.
func New(o Options) (*Engine, error) {
	config, err := readConfig(o.ConfigFile)
	if err != nil {
		return nil, err
	}
	warn := o.Warn
	if warn == nil {
		warn = func(string) {}
	}
	dir, err := cacheDir(o.CacheDir)
	if err != nil {
		return nil, err
	}
	store := &git.Store{Dir: dir, Offline: o.Offline, Env: o.GitEnv, Warn: warn}
	loader, err := source.NewLoader(config, store)
	if err != nil {
		return nil, err
	}
	inputs := &fileSet{}
	return &Engine{
		evaluator: policy.NewEvaluator(noteLocal{loader, inputs}),
		registry:  resolve.New(config.Resolvers, o.LookupEnv),
		loader:    loader,
		store:     store,
		warn:      warn,
		inputs:    inputs,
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
		return nil, diag.FileError(file, err)
	}
	config, err := document.ReadConfig(file, data)
	if err != nil {
		return nil, err
	}
	return config, locateCommands(config, file)
}

// locateCommands makes relative commands that contain a path separator start at
// the folder of the settings file. The result is absolute, as "./x" joined with
// "." would become a bare name, which is looked up in PATH.
func locateCommands(c *document.Config, file string) error {
	for scheme, r := range c.Resolvers {
		if filepath.IsAbs(r.Command) || !strings.ContainsFunc(r.Command, func(c rune) bool { return c == '/' || c == filepath.Separator }) {
			continue
		}
		command, err := filepath.Abs(filepath.Join(filepath.Dir(file), r.Command))
		if err != nil {
			return err
		}
		r.Command = command
		c.Resolvers[scheme] = r
	}
	return nil
}

// Describe reports what a policy needs. ref is a reference as in a binding,
// relative to the current folder. set fills variables for a try and, unlike a
// binding, may hold literals for secrets.
func (e *Engine) Describe(ctx context.Context, ref string, set map[string]any) (*Description, error) {
	if err := checkReference(ref); err != nil {
		return nil, err
	}
	return e.evaluator.Describe(ctx, ref, set)
}

// Resolve reads the bindings in files and folders and resolves them to their
// core policies. It reports the problems of all bindings, joined. Values that
// are not read are not checked: only ReadSecrets finds what is wrong with them.
// A folder or list without bindings is no error: Options.Warn is called for it.
func (e *Engine) Resolve(ctx context.Context, paths []string, s Secrets) ([]*ResolvedBinding, error) {
	bindings, err := document.LoadBindings(paths, e.warn)
	if err != nil {
		return nil, err
	}
	var (
		result []*ResolvedBinding
		errs   []error
	)
	for _, b := range bindings {
		r, err := e.evaluator.Evaluate(ctx, b, e.pointers(s))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if s != ReadSecrets && r.Policy == RenderSecrets { // the only one that takes literal secrets
			hide(r, s)
		}
		result = append(result, r)
	}
	errs = append(errs, render.CheckNames(result))
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return result, nil
}

// Render fills a template with bindings and with values files. The template is
// a local file or the full address of one in a repository.
func (e *Engine) Render(ctx context.Context, template string, bindings []*ResolvedBinding, valuesFiles []string) ([]byte, error) {
	name, text, err := e.readTemplate(ctx, template)
	if err != nil {
		return nil, err
	}
	var values []*document.Values
	for _, file := range valuesFiles {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, diag.FileError(file, err)
		}
		v, err := document.ReadValues(file, data)
		if err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return render.Render(name, string(text), bindings, values)
}

// pointers implements policy.Pointers for each kind of Secrets.
type pointers struct {
	registry *resolve.Registry
	secrets  Secrets
	files    *fileSet
}

func (e *Engine) pointers(s Secrets) policy.Pointers { return pointers{e.registry, s, e.inputs} }

func (p pointers) IsPointer(value string) bool { return p.registry.IsPointer(value) }

func (p pointers) Value(ctx context.Context, ptr policy.Pointer) (any, error) {
	if name, ok := p.registry.File(ptr.Text, ptr.File); ok {
		p.files.add(name)
	}
	if p.secrets == ReadSecrets {
		return p.registry.Read(ctx, ptr.Text, ptr.File)
	}
	return policy.StandIn{Value: p.secrets.standIn(ptr)}, nil
}

// standIn returns what is used instead of a value that is not read.
func (s Secrets) standIn(ptr policy.Pointer) any {
	switch {
	case s == SkipSecrets && ptr.Secret:
		return secretText
	case s == SkipSecrets:
		return "<" + ptr.Text + ">"
	case ptr.Type == document.Number:
		return 1
	case ptr.Type == document.Boolean:
		return true
	default:
		return fmt.Sprintf("fake-%s-%s", ptr.Binding, ptr.Name)
	}
}

const secretText = "<secret>"

// hide replaces the secrets that a binding has as they are, and not as
// stand-ins, because they never passed through pointers.
func hide(b *ResolvedBinding, s Secrets) {
	for i := range b.Parameters {
		p := &b.Parameters[i]
		switch {
		case !p.Secret || p.StandIn:
			continue
		case s == SkipSecrets:
			p.Value = secretText
		default:
			p.Value = fake(p.Value, fmt.Sprintf("fake-%s-%s", b.ID, p.Name))
		}
		p.StandIn = true
	}
}

// fake replaces every value inside v and keeps the lists and maps, so that a
// template finds the fields it expects.
func fake(v any, text string) any {
	switch v := v.(type) {
	case []any:
		list := make([]any, len(v))
		for i, item := range v {
			list[i] = fake(item, text)
		}
		return list
	case map[string]any:
		m := make(map[string]any, len(v))
		for key, item := range v {
			m[key] = fake(item, text)
		}
		return m
	case nil:
		return nil
	case string:
		return text
	case bool:
		return true
	default:
		return 1
	}
}
