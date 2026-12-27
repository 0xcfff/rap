package source

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/policy"
)

// Loader is the policy.Loader for every kind of reference. It downloads what
// is not in the cache.
type Loader struct {
	store   *git.Store
	folders map[string]folder // by prefix, from rap.yaml
}

// NewLoader returns a loader with the sources of the settings file.
func NewLoader(c *document.Config, s *git.Store) (*Loader, error) {
	f, err := folders(c)
	if err != nil {
		return nil, err
	}
	return &Loader{store: s, folders: f}, nil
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

// IsCached reports whether ref is a full address with a commit that is in the
// cache, so that loading it downloads nothing.
func (l *Loader) IsCached(ref string) bool {
	a, err := parseAddress(ref)
	return err == nil && l.store.Has(a.repository, a.version)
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
