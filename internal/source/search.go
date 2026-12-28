package source

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/paths"
	"github.com/0xcfff/rap/internal/policy"
)

// Place is a file in a repository that has the ID of a search.
type Place struct {
	Address policy.Address
	// Reference names the file from everywhere. It is empty if the path has a
	// character that a reference cannot have.
	Reference string
}

// Result is what a search in the sources has found and what it has not seen.
type Result struct {
	Places []Place
	// Searched are the sources with the version that was searched.
	Searched []string
	// Replaced says for each source of the user that was left out, because the
	// settings of the repository have another default version of it, which of the
	// two was searched.
	Replaced []string
	// Unversioned are the sources that were left out, as nothing says which
	// version to search.
	Unversioned []string
	// Absent says for each repository without the wanted version that it has none.
	Absent []error
	// Unsearched are the sources that could not be searched, with the reason.
	Unsearched []error
	// Unseen are the files whose ID cannot be read, with the reason.
	Unseen []error
}

// Find looks for the policies with an ID in the folder of every source, std
// included, at version or, if it is empty, at the default version of the source.
// With isFound, somebody has found the ID already, and nothing is downloaded. The
// ID and the version are checked by the caller. The error is only that of ctx.
//
// A source that another settings file replaces is searched too: the settings of
// a repository could otherwise make a policy of the user disappear, and offer
// their own with the same ID. Another tag of the same folder is only an update,
// so the replaced one is left out if the ID is there, and Replaced says so. A commit is none, as
// GitHub also serves those of forks under the address of the original.
//
// The IDs of all std policies start with "std.". For every other ID that is
// found, the result does not mention that std was not searched.
func (l *Loader) Find(ctx context.Context, id, version string, isFound bool) (*Result, error) {
	var (
		r           = &Result{}
		seen        = map[folder]bool{}       // two prefixes can stand for one folder
		searched    = map[folder]bool{}       // without the version
		updated     = map[folder]definition{} // the same, with the ID at a tag
		unversioned []definition
		unsearched  = map[string]error{} // by source
	)
	for _, source := range l.sources {
		f := source.folder
		wanted := version
		if wanted == "" {
			wanted = f.version
		}
		if wanted == "" {
			unversioned = append(unversioned, source)
			continue
		}
		f.version = wanted
		if source.prefix == stdPrefix {
			var ok bool
			if f.version, ok = stdTag(wanted); !ok {
				if source.replacedIn == "" {
					r.Absent = append(r.Absent, fmt.Errorf("%s has only versions such as v1.0.0", stdPrefix))
				}
				continue
			}
		}
		if seen[f] {
			continue
		}
		if by, ok := updated[f.anyVersion()]; ok && source.replacedIn != "" {
			// Both have the version of the ID if it has one. What a program chooses
			// in its options needs no warning.
			if !by.inCode {
				r.Replaced = append(r.Replaced, fmt.Sprintf("source %s at its default version %s of %s, not at %s of %s: the settings of the repository win",
					by.prefix, by.folder.version, by.file, source.folder.version, source.file))
			}
			continue
		}
		seen[f] = true
		files, commit, err := l.list(ctx, f, isFound)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			// A default version that does not exist is a mistake in the source.
			if none, ok := errors.AsType[*git.NoVersionError](err); ok && version != "" {
				r.Absent = append(r.Absent, none)
			} else {
				unsearched[source.String()] = fmt.Errorf("source %s: %w", source, err)
			}
			continue
		}
		searched[f.anyVersion()] = true
		r.Searched = append(r.Searched, source.prefix+"@"+wanted+source.of())
		for _, file := range files {
			a := policy.Address{Repository: f.repository, Commit: commit, Path: file.path}
			switch {
			case file.err != nil:
				if !slices.ContainsFunc(r.Unseen, func(err error) bool { return errors.Is(err, file.err) }) {
					r.Unseen = append(r.Unseen, file.err)
				}
			case slices.Contains(file.ids, id):
				if _, ok := updated[f.anyVersion()]; !ok && !git.IsCommit(f.version) {
					updated[f.anyVersion()] = source
				}
				if !slices.ContainsFunc(r.Places, func(p Place) bool { return p.Address == a }) {
					r.Places = append(r.Places, Place{a, reference(f, file.path)})
				}
			}
		}
	}

	matters := func(source definition) bool {
		return source.prefix != stdPrefix || strings.HasPrefix(id, stdPrefix+".") || !isFound && len(r.Places) == 0
	}
	for _, source := range l.sources {
		if err := unsearched[source.String()]; err != nil && matters(source) {
			r.Unsearched = append(r.Unsearched, err)
		}
	}
	for _, source := range unversioned {
		if !searched[source.folder] && matters(source) {
			r.Unversioned = append(r.Unversioned, source.String())
		}
	}
	return r, nil
}

// anyVersion returns the folder without its version.
func (f folder) anyVersion() folder {
	f.version = ""
	return f
}

// reference returns the full address of a file, or "" if it would mean another.
func reference(f folder, file string) string {
	ref := f.repository + "//" + file + "@" + f.version
	if a, err := parseAddress(ref); err != nil || a != (address{f.repository, file, f.version}) {
		return ""
	}
	return ref
}

// listing is a folder of a commit, and listed a file in it.
type (
	listing struct{ repository, commit, path string }
	listed  struct {
		path string
		ids  []string
		err  error // the IDs cannot be read
	}
)

// list reads the IDs in the *.yaml and *.yml files of a folder, once for each
// commit.
func (l *Loader) list(ctx context.Context, f folder, cachedOnly bool) (files []listed, commit string, err error) {
	if cachedOnly {
		var ok bool
		if commit, ok = l.store.Cached(f.repository, f.version); !ok {
			return nil, "", fmt.Errorf("%s@%s is not in the cache", f.repository, f.version)
		}
	} else if commit, err = l.store.Commit(ctx, f.repository, f.version); err != nil {
		return nil, "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	key := listing{f.repository, commit, f.path}
	if files, ok := l.listed[key]; ok {
		return files, commit, nil
	}
	names, err := l.store.List(ctx, f.repository, commit, f.path)
	if err != nil {
		return nil, "", err
	}
	for _, name := range names {
		if !paths.IsYAML(name) {
			continue
		}
		file := listed{path: path.Join(f.path, name)}
		shown := diag.Printable(policy.Address{Repository: f.repository, Commit: commit, Path: file.path}.String())
		data, err := l.store.ReadFile(ctx, f.repository, commit, file.path)
		if err == nil {
			file.ids, file.err = document.PolicyIDs(shown, data)
		} else {
			file.err = &diag.Error{File: shown, Reason: err.Error()}
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		files = append(files, file)
	}
	if l.listed == nil {
		l.listed = map[listing][]listed{}
	}
	l.listed[key] = files
	return files, commit, nil
}
