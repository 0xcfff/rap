package rap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/paths"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/source"
)

// FindPolicy looks for the policy with an ID in everything that the engine knows
// and describes it, as Describe does. Description.Reference is then the
// reference to it, valid as long as the current folder stays the same.
//
// It searches the core policies, the lookup paths and the folder of every
// source, "std" included, but no folders in them. An ID can have a version, such
// as "crm.api@v1.2.0": then only the sources are searched, at that version, and
// those without it are left out. Without one, a source is searched at its default
// version, Source.Version, and left out if it has none.
//
// A version that is not in the cache is downloaded, unless a lookup path has the
// ID already. An ID in more than one place is an error that names them all.
// Options.Warn is called once with all sources that could have the ID too but
// were not searched, as they have no default version or cannot be reached, and
// for each file whose ID cannot be read; if nothing is found, these are part of
// the error. A source that the settings of a repository replace in those of the
// user is searched too. If both only have another default version of the same
// folder, that of the repository is used, and a warning names both.
func (e *Engine) FindPolicy(ctx context.Context, id string) (*Description, error) {
	name, version, hasVersion := strings.Cut(id, "@")
	switch {
	case !document.IsPolicyID(name):
		return nil, errNotAnID // it is not shown, as it can be anything
	case policy.IsCore(name) && hasVersion:
		return nil, fmt.Errorf("the core policy %s is built in and has no version", name)
	case policy.IsCore(name):
		return e.Describe(ctx, name, nil)
	case hasVersion:
		if err := git.CheckVersion(version); err != nil {
			return nil, err
		}
	}

	var (
		found    []string // for messages
		ref      string
		searched []string
	)
	if !hasVersion {
		files, err := e.findLocal(name)
		if err != nil {
			return nil, err
		}
		for _, file := range files {
			if ref, err = localReference(file); err != nil {
				return nil, err
			}
			found = append(found, ref)
		}
		for _, p := range e.lookup {
			searched = append(searched, p.shown())
		}
	}
	remote, err := e.loader.Find(ctx, name, version, len(found) > 0)
	if err != nil {
		return nil, err
	}
	for _, p := range remote.Places {
		ref = p.Reference
		found = append(found, cmp.Or(ref, diag.Printable(p.Address.String())))
	}
	switch {
	case len(found) == 0:
		return nil, notFound(id, append(searched, remote.Searched...), remote)
	case len(found) > 1:
		return nil, fmt.Errorf("the ID %s is in more than one place: %s; use the reference of the one you mean instead of the ID", name, strings.Join(found, ", "))
	case ref == "":
		return nil, &diag.Error{File: found[0], Reason: "has the ID " + name + ", but no reference can name it, as its path has a special character"}
	}
	for _, text := range remote.Replaced {
		e.warn(fmt.Sprintf("%s was found in %s", name, text))
	}
	var reasons, unseen []string
	for _, err := range remote.Unsearched {
		reasons = append(reasons, err.Error())
	}
	if len(remote.Unversioned) > 0 {
		reasons = append(reasons, "without a default version, these sources were not searched: "+strings.Join(remote.Unversioned, ", "))
	}
	if len(reasons) > 0 {
		unseen = append(unseen, strings.Join(reasons, "; "))
	}
	for _, err := range remote.Unseen {
		unseen = append(unseen, err.Error())
	}
	for _, reason := range unseen {
		e.warn(fmt.Sprintf("%s was found in %s, but it is not known whether there is another one: %s", name, ref, reason))
	}
	return e.Describe(ctx, ref, nil)
}

var errNotAnID = errors.New("not the ID of a policy: one or more parts joined by dots, each of lowercase letters, digits and hyphens, with a version after @ if needed, such as crm.api@v1.2.0; a path or another reference is not an ID")

// notFound says where an ID was looked for and what was left out.
func notFound(id string, searched []string, r *source.Result) error {
	text := "no policy with the ID " + id
	if len(searched) > 0 {
		text += " in " + strings.Join(searched, ", ") + "; folders in them are not read"
	}
	if len(r.Unversioned) > 0 {
		text += fmt.Sprintf("; not searched, as they have no default version: %s; give a version with the ID, such as %s@v1.2.0", strings.Join(r.Unversioned, ", "), id)
	}
	if reasons := errors.Join(slices.Concat(r.Absent, r.Unsearched, r.Unseen)...); reasons != nil {
		return fmt.Errorf("%s\n%w", text, reasons)
	}
	return errors.New(text)
}

// findLocal returns the files in the lookup paths that have the ID.
func (e *Engine) findLocal(id string) ([]string, error) {
	var files []string
	for _, folder := range e.lookup {
		policies, err := document.LoadPolicies(folder.shown())
		if err != nil {
			return nil, err
		}
		for _, p := range policies {
			file := p.Source.File
			if p.ID == id && !slices.ContainsFunc(files, func(other string) bool { return sameFile(file, other) }) {
				files = append(files, file)
			}
		}
	}
	return files, nil
}

func sameFile(a, b string) bool {
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}

// localReference returns the path of a file as a reference from the current
// folder.
func localReference(file string) (string, error) {
	path, err := paths.Rel(file)
	if err != nil {
		return "", &diag.Error{File: file, Reason: "cannot be named from the current folder"}
	}
	if path = filepath.ToSlash(path); !policy.IsLocal(path) {
		path = "./" + path
	}
	return path, nil
}
