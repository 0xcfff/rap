package rap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/paths"
	"github.com/0xcfff/rap/internal/source"
)

// Fetched is a version of a repository in the cache, with the fields Repository,
// Version, the tag or commit ID that was asked for, and Commit.
type Fetched = git.Version

// FetchOptions say what Fetch downloads.
type FetchOptions struct {
	Policies  []string  // references as in a binding, relative to the current folder
	Bindings  []Binding // their policies
	Templates []string  // full addresses, or local files, which must exist
}

// Fetch downloads the policies and templates in o, with everything they
// extend. A local file must exist. Unlike
// the other methods it asks for the commit of every tag again and warns when
// one has moved. It returns every version it has met, sorted. It
// fails with Options.Offline: to check what is in the cache, use Describe and
// Resolve with it.
func (e *Engine) Fetch(ctx context.Context, o FetchOptions) ([]Fetched, error) {
	if e.store.Offline {
		return nil, errors.New("nothing can be fetched with Options.Offline")
	}
	list, err := documents(o.Bindings)
	if err != nil {
		return nil, err
	}
	e.store.Recheck()
	var errs []error
	for _, ref := range o.Policies {
		if err := checkReference(ref); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, e.evaluator.Follow(ctx, ref))
	}
	for _, b := range list {
		_, err := e.evaluator.Chain(ctx, b)
		errs = append(errs, err)
	}
	for _, t := range o.Templates {
		_, _, err := e.readTemplate(ctx, t) // a local one too: an address without // looks like one
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return e.store.Versions(), nil
}

// readTemplate reads a local template or one in a repository. name is what
// errors in it call the file.
func (e *Engine) readTemplate(ctx context.Context, template string) (name string, text []byte, err error) {
	if !source.IsAddress(template) {
		if text, err = os.ReadFile(template); err != nil {
			if strings.Contains(template, "@") { // maybe an address with credentials
				template = "<template>"
			}
			return "", nil, diag.FileError(template, err)
		}
		return template, text, nil
	}
	name, text, err = e.loader.Template(ctx, template)
	if err != nil {
		file, _ := source.Printable(template)
		return "", nil, &diag.Error{File: file, Reason: err.Error()}
	}
	return name, text, nil
}

// checkReference refuses a reference from the command line that no message may
// show.
func checkReference(ref string) error {
	if file, err := source.Printable(ref); err != nil {
		return &diag.Error{File: file, Reason: err.Error()}
	}
	return nil
}

// cacheDir returns the cache folder as an absolute path, as git runs in it.
// Without a home folder there is none, which is an error only when it is used:
// local policies need no cache.
func cacheDir(dir string) (string, error) {
	if dir != "" {
		return paths.Abs(dir)
	}
	user, err := os.UserCacheDir()
	if err != nil {
		return "", nil
	}
	return filepath.Join(user, "rap"), nil
}
