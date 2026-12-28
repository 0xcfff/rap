// Package rap resolves resource access policies: it connects policies, which
// say how a system is accessed, with bindings, which say where the secrets
// are, and renders the result through templates.
//
// A Binding is made in code, where Secret marks a secret, or read from files with
// Engine.LoadBindings.
//
// New returns an Engine. Options say where policies come from, and
// Engine.FindPolicy finds one by its ID. The method Resolve returns bindings with their values,
// Render fills a template with them, and Seal writes them to
// an encrypted profile for another party. Unseal opens a profile, and
// ResolveProfile returns its bindings for Render. Describe, Resolve with
// SkipSecrets and CheckProfiles check and show without reading a secret, and
// Warnings finds what is valid but likely wrong.
//
// Problems in files are of type *Error, several of them joined. No error or
// warning contains a secret that was read; the error output of a resolver
// command and the error of a Resolver are shown as they are. The values in a ResolvedBinding and what Render
// and Unseal return do contain secrets.
//
// The rap command is a thin layer over this package. The guides for policies,
// bindings, templates and profiles are in the folder docs/user-guides of the
// repository.
package rap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/render"
	"github.com/0xcfff/rap/internal/resolve"
	"github.com/0xcfff/rap/internal/source"
)

type (
	// Error is a problem in a file or in a Binding made in code, with the fields
	// File, which is `binding "crm"` for the latter, Line (0 if unknown),
	// Field (such as "bindings[1].parameters.token", empty for the whole file)
	// and Reason. Use errors.As to get it; several can be joined.
	Error = diag.Error
	// Description says what a policy needs and what it fixes. Its fields are ID
	// and Title, those of the policy, where a core policy has its name as ID;
	// Reference, for Binding.Policy with an empty Dir; Chain, the references from the policy to its core policy; Open, a list of
	// Variable; Fixed, a list of Parameter; and Unused, a warning for each
	// variable that the policy declares and does not use.
	//
	// In Fixed, an open variable is written as "{{ .name }}", also inside a longer
	// text. A parameter of the core policy that is not in Fixed is the open
	// variable of the same name. The same goes for a partial ResolvedBinding.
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
	// ID; ResolvedFrom, the reference in the binding; PolicyID and PolicyTitle,
	// those of the policy that it names; Policy, the name of the core policy; Parameters, a list of Parameter with every value, defaults
	// included; Metadata; and Source, whose field File names the file it comes from
	// or, for a Binding made in code, the binding. For a partial
	// binding Open lists the variables without a value in it, also those with a
	// default, and Fixed the parameters as far as they do not depend on those.
	ResolvedBinding = policy.ResolvedBinding
)

// RenderSecrets is the core policy that carries secrets for templates.
const RenderSecrets = policy.RenderSecrets

// Options are the settings of an Engine. The zero value is ready to use.
type Options struct {
	// ConfigFile is the settings file, which must exist. If it is empty, New
	// looks for settings as the command does: in .rap/config.yaml of the Git
	// repository that holds the current folder and in rap/config.yaml of the
	// user's folder for settings. Both are optional; for a name that both define
	// the repository's counts.
	ConfigFile string
	// NoConfig reads no settings files at all, so that neither the current
	// folder nor the user changes what the program does. It excludes ConfigFile.
	NoConfig bool
	// LookupPaths are folders with policies for FindPolicy, on top of those in the
	// settings files. A relative one starts at the folder that is current when
	// New is called. Folders in them are not read.
	LookupPaths []string
	// Sources are the prefixes of short names such as "acme.crm@v1.2.0", and
	// what FindPolicy searches. One replaces that of the settings files with the
	// same prefix, as a whole. "core" and "std" are built in; "std" can get a
	// Source with only a Version.
	Sources map[string]Source
	// Resolvers read the pointers of further schemes, by scheme without "://".
	// One replaces the command of the settings files for the same scheme. "env"
	// and "file" are built in; for env use LookupEnv.
	Resolvers map[string]Resolver
	// Warn, if set, is called with what is not an error but may be a mistake.
	Warn func(message string)
	// LookupEnv serves env:// pointers. Default: os.LookupEnv.
	LookupEnv func(name string) (string, bool)
	// CacheDir holds what is downloaded. What is in it is trusted, so nobody else
	// should be able to write there. Default: cacheDir of the user's own settings
	// file, then rap in the user cache folder.
	CacheDir string
	// Offline forbids downloads: only what is in the cache can be used.
	Offline bool
	// DownloadTimeout ends the download of a version of a repository that takes
	// longer. Default: 5 minutes.
	DownloadTimeout time.Duration
	// GitEnv has environment variables for git, as NAME=value, on top of those
	// of the process.
	GitEnv []string
}

// Source is a folder with policies in a Git repository.
type Source struct {
	// Address is the repository and the folder, without a version, such as
	// "github.com/acme/infra//access/policies"; the folder "." is the top. It must
	// be empty for "std", whose address is built in.
	Address string
	// Version is the tag or full commit ID in which FindPolicy searches for an ID
	// without a version. For "std" it is a tag, without "policies/". Without it,
	// FindPolicy leaves the source out then. A reference always needs its own
	// version.
	Version string
}

// Resolver reads the value behind a pointer, which it gets as a whole, such as
// "vault://crm/token". It is called once for each pointer, possibly from several
// goroutines, and should stop when ctx ends. The value is used as it is.
//
// Its error is shown, so it must not contain a secret, just as the error output
// of a resolver command. An error that has the returned value in it is replaced.
type Resolver = func(ctx context.Context, pointer string) (string, error)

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
	places    string // where settings are looked for
	lookup    []lookupPath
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

// InputFiles returns the settings files and the local files that the bindings
// and policies used so far refer to: policies, and what file:// pointers name,
// also if it was not read. A program that writes a file should not replace one of them, nor a file that
// it named itself.
func (e *Engine) InputFiles() []string {
	e.inputs.mu.Lock()
	defer e.inputs.mu.Unlock()
	return slices.Sorted(maps.Keys(e.inputs.names))
}

// New returns an Engine. A wrong option is an *Error with "Options" as its File
// and the option as its Field.
func New(o Options) (*Engine, error) {
	warn := o.Warn
	if warn == nil {
		warn = func(string) {}
	}
	settings, err := readSettings(o, warn)
	if err != nil {
		return nil, err
	}
	dir, err := cacheDir(cmp.Or(o.CacheDir, settings.cacheDir))
	if err != nil {
		return nil, err
	}
	store := &git.Store{Dir: dir, Offline: o.Offline, Timeout: o.DownloadTimeout, Env: o.GitEnv, Warn: warn}
	loader, err := source.NewLoader(store, settings.places, settings.configs...)
	if err != nil {
		return nil, err
	}
	inputs := &fileSet{}
	for _, file := range settings.files {
		inputs.add(file)
	}
	return &Engine{
		evaluator: policy.NewEvaluator(noteLocal{loader, inputs}),
		registry:  resolve.New(settings.resolvers(), o.Resolvers, o.LookupEnv),
		loader:    loader,
		store:     store,
		warn:      warn,
		inputs:    inputs,
		places:    settings.places,
		lookup:    settings.lookup,
	}, nil
}

// Describe reports what a policy needs. ref is a reference as in a binding,
// relative to the current folder. set fills variables for a try and, unlike a
// binding, may hold literals for secrets. An *Error about it has "Describe(set)" as
// its File.
func (e *Engine) Describe(ctx context.Context, ref string, set map[string]any) (*Description, error) {
	if err := checkReference(ref); err != nil {
		return nil, err
	}
	return e.evaluator.Describe(ctx, ref, set)
}

// Resolve resolves bindings to their core policies. It reports the problems of all bindings, joined. Values that
// are not read are not checked: only ReadSecrets finds what is wrong with them.
// Options.Warn is called for a secret for templates that looks like a pointer
// without a resolver, which is no error.
func (e *Engine) Resolve(ctx context.Context, bindings []Binding, s Secrets) ([]*ResolvedBinding, error) {
	list, err := documents(bindings)
	if err != nil {
		return nil, err
	}
	var (
		result []*ResolvedBinding
		errs   []error
	)
	for _, b := range list {
		e.warnOfSchemes(b)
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

// warnOfSchemes warns of secrets for templates that may be mistyped pointers. For
// every other secret, text that is not a pointer is an error.
func (e *Engine) warnOfSchemes(b document.Binding) {
	if b.Policy != RenderSecrets {
		return
	}
	var walk func(field string, v any)
	walk = func(field string, v any) {
		switch v := v.(type) {
		case string:
			if scheme := e.registry.UnknownScheme(v); scheme != "" {
				e.warn(b.Source.Errorf(field, "looks like a pointer, but no resolver for %s:// is in the settings, looked for in %s; the text itself is used as the secret", scheme, e.places).Error())
			}
		case []any:
			for i, item := range v {
				walk(fmt.Sprintf("%s[%d]", field, i), item)
			}
		case map[string]any:
			for _, name := range slices.Sorted(maps.Keys(v)) {
				walk(diag.Join(field, name), v[name])
			}
		}
	}
	walk("parameters", b.Parameters)
}

// Warnings returns what is no error in any single binding, but makes the result
// of all of them wrong or shows a mistake: variables that a policy declares and
// never uses, bindings that can match the same request, different policies with
// the same ID, and bindings to
// RenderSecrets without parameters. Each is an *Error with a position.
//
// Give it all bindings of a run, resolved with SkipSecrets, and the descriptions
// of policies that are to be checked too, with those they extend. No other method
// than Seal does this by itself.
func Warnings(bindings []*ResolvedBinding, policies ...*Description) []error {
	return policy.Warnings(bindings, policies...)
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
	places   string
}

func (e *Engine) pointers(s Secrets) policy.Pointers {
	return pointers{e.registry, s, e.inputs, e.places}
}

func (p pointers) IsPointer(value string) bool { return p.registry.IsPointer(value) }

func (p pointers) NoResolver(value string) string {
	if p.IsPointer(value) || !resolve.LooksLikePointer(value) {
		return ""
	}
	return "no resolver for it is in the settings, looked for in " + p.places
}

func (p pointers) Value(ctx context.Context, ptr policy.Pointer) (any, error) {
	if ptr.Given != nil {
		switch p.secrets {
		case ReadSecrets:
			return ptr.Given.Value, nil
		case FakeSecrets: // a list or map keeps its form
			return policy.StandIn{Value: fake(ptr.Given.Value, fakeText(ptr.Binding, ptr.Name))}, nil
		}
		return policy.StandIn{Value: document.HiddenSecret}, nil
	}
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
		return document.HiddenSecret
	case s == SkipSecrets:
		return "<" + ptr.Text + ">"
	case ptr.Type == document.Number:
		return 1
	case ptr.Type == document.Boolean:
		return true
	default:
		return fakeText(ptr.Binding, ptr.Name)
	}
}

func fakeText(binding, name string) string { return fmt.Sprintf("fake-%s-%s", binding, name) }

// hide replaces the secrets that a binding has as they are, and not as
// stand-ins, because they never passed through pointers.
func hide(b *ResolvedBinding, s Secrets) {
	for i := range b.Parameters {
		p := &b.Parameters[i]
		switch {
		case !p.Secret || p.StandIn:
			continue
		case s == SkipSecrets:
			p.Value = document.HiddenSecret
		default:
			p.Value = fake(p.Value, fakeText(b.ID, p.Name))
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
