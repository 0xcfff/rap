package source

import (
	"context"
	"errors"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/policy"
)

// Loader is the policy.Loader for every kind of reference. It downloads what
// is not in the cache.
type Loader struct {
	store   *git.Store
	folders map[string]folder // by prefix, from the settings; std only if it has a default version
	places  string            // where settings are looked for
	sources []definition      // for Find; those that count come first

	mu     sync.Mutex
	listed map[listing][]listed
}

// definition is a source as one of the settings files has it.
type definition struct {
	prefix string
	folder folder
	file   string // that it is from; empty for std without a default version
	inCode bool   // it is from the options and not from a file
	// replacedIn is the file, if another one has replaced the source.
	replacedIn string
}

// String names the source for messages.
func (d definition) String() string { return d.prefix + d.of() }

func (d definition) of() string {
	if d.replacedIn == "" {
		return ""
	}
	return " of " + d.replacedIn
}

// NewLoader returns a loader with the sources of the settings files. If several
// define the same prefix, the first one counts. places says for messages where
// settings are looked for.
func NewLoader(s *git.Store, places string, configs ...*document.Config) (*Loader, error) {
	l := &Loader{store: s, folders: map[string]folder{}, places: places}
	var (
		replaced []definition
		first    = map[string]definition{} // by prefix
		errs     []error
	)
	for _, c := range configs {
		defined, err := folders(c)
		errs = append(errs, err)
		for _, prefix := range slices.Sorted(maps.Keys(defined)) {
			if _, ok := l.folders[prefix]; ok {
				replaced = append(replaced, definition{prefix: prefix, folder: defined[prefix], file: c.Source.File, replacedIn: c.Source.File})
				continue
			}
			first[prefix] = definition{prefix: prefix, folder: defined[prefix], file: c.Source.File, inCode: c.Source.InCode}
			l.folders[prefix] = defined[prefix]
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if _, ok := first[stdPrefix]; !ok {
		first[stdPrefix] = definition{prefix: stdPrefix, folder: std} // without a default version
	}
	for _, prefix := range slices.Sorted(maps.Keys(first)) {
		l.sources = append(l.sources, first[prefix])
	}
	l.sources = append(l.sources, replaced...)
	return l, nil
}

// Load implements policy.Loader.
func (l *Loader) Load(ctx context.Context, ref string, from policy.Address) (*policy.Loaded, error) {
	inRepository := from.Repository != ""
	var (
		a   address
		err error
	)
	switch {
	case policy.IsLocal(ref) && !inRepository:
		return policy.LocalLoader{}.Load(ctx, ref, from)
	case policy.IsLocal(ref):
		a, err = beside(from, ref)
	case strings.Contains(ref, "//"):
		a, err = parseAddress(ref)
	default:
		a, err = l.expand(ref, inRepository)
	}
	if err != nil {
		return nil, err
	}
	found, data, err := l.read(ctx, a)
	if err != nil {
		return nil, err
	}
	p, err := document.ReadPolicy(found.String(), data)
	if err != nil {
		return nil, err
	}
	return &policy.Loaded{Address: found, Policy: p}, nil
}

// beside returns the address of a local reference in a file of a repository:
// the same repository and commit.
func beside(from policy.Address, ref string) (address, error) {
	file := path.Join(path.Dir(from.Path), ref)
	if file == ".." || strings.HasPrefix(file, "../") {
		return address{}, errors.New("leaves the repository: a local file must be in the same one")
	}
	return address{from.Repository, file, from.Commit}, checkPath(file)
}

func (l *Loader) read(ctx context.Context, a address) (policy.Address, []byte, error) {
	commit, err := l.store.Commit(ctx, a.repository, a.version)
	if err != nil {
		return policy.Address{}, nil, err
	}
	data, err := l.store.ReadFile(ctx, a.repository, commit, a.path)
	return policy.Address{Repository: a.repository, Commit: commit, Path: a.path}, data, err
}

// IsAddress reports whether a template is given by its full address. A local
// path that contains // must start with / or a dot.
func IsAddress(template string) bool {
	return strings.Contains(template, "//") && !strings.HasPrefix(template, ".") && !path.IsAbs(template)
}

// Template reads a template by its full address. name is what errors call it.
func (l *Loader) Template(ctx context.Context, ref string) (name string, text []byte, err error) {
	a, err := parseAddress(ref)
	if err != nil {
		return "", nil, err
	}
	found, text, err := l.read(ctx, a)
	return found.String(), text, err
}

// Printable returns a reference from the command line for messages. One that
// has none of the known forms may hold credentials or be a secret: then it is
// replaced, and the error says what is wrong with it.
func Printable(ref string) (string, error) {
	if policy.IsLocal(ref) {
		return ref, nil
	}
	if repository, _, ok := strings.Cut(ref, "//"); ok {
		if _, err := checkRepository(repository); err != nil {
			return "<address>", err
		}
		return ref, nil
	}
	name, version, hasVersion := strings.Cut(ref, "@")
	if !isShortName(name) || hasVersion && version != "" && git.CheckVersion(version) != nil {
		return "<reference>", errUnknownForm
	}
	return ref, nil
}
