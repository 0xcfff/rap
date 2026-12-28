// Package source finds policies and templates by their references: local files
// and files in Git repositories, by full address or by short name.
package source

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/git"
)

// The std policies. A user writes only vX.Y.Z of their tags.
const (
	stdPrefix     = document.Std
	stdRepository = "github.com/0xcfff/rap"
	stdFolder     = "policies"
	stdTags       = "policies/"
)

// address is a file in a repository, all parts checked.
type address struct {
	repository string // e.g. "github.com/acme/infra"
	path       string // clean, relative to the repository
	version    string // a tag or a full commit ID
}

// folder is what a prefix stands for.
type folder struct {
	repository string
	path       string // clean; "." for the whole repository
	version    string // for the search by ID; empty if there is none
}

// parseAddress reads repository//path@version. Errors do not quote ref, which
// may hold credentials by mistake.
func parseAddress(ref string) (address, error) {
	repository, rest, _ := strings.Cut(ref, "//")
	repository, err := checkRepository(repository)
	if err != nil {
		return address{}, err
	}
	// The first @ ends the path: tags such as pkg@1.0.0 are common, paths are not.
	file, version, _ := strings.Cut(rest, "@")
	if err := checkPath(file); err != nil {
		return address{}, err
	}
	if version == "" {
		return address{}, errNoVersion
	}
	return address{repository, file, version}, git.CheckVersion(version)
}

var errNoVersion = errors.New("needs a version: a tag or a full commit ID after @")

var (
	host    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)
	segment = regexp.MustCompile(`^[A-Za-z0-9._~][A-Za-z0-9._~-]*$`)
)

// checkRepository checks host/path and returns it with the host in lower case.
func checkRepository(s string) (string, error) {
	switch {
	case strings.HasSuffix(s, ":") || strings.Contains(s, "::"):
		return "", errors.New("write the repository without https:// or another scheme, such as github.com/acme/infra")
	case strings.Contains(s, "@"):
		return "", errors.New("the repository must not contain a user or password: they come from your git setup")
	}
	parts := strings.Split(s, "/")
	valid := len(parts) > 1 && host.MatchString(parts[0])
	for _, p := range parts[1:] {
		valid = valid && segment.MatchString(p) && p != "." && p != ".."
	}
	if !valid {
		return "", errors.New("the repository must be a host and a path, such as github.com/acme/infra")
	}
	parts[0] = strings.ToLower(parts[0])
	return strings.Join(parts, "/"), nil
}

// checkPath checks a path inside a repository. It must be clean.
func checkPath(s string) error {
	bad := s == "" || strings.HasPrefix(s, "-") || strings.ContainsRune(s, '\\') || strings.ContainsFunc(s, unicode.IsControl)
	for p := range strings.SplitSeq(s, "/") {
		bad = bad || p == "" || p == "." || p == ".."
	}
	if bad {
		return errors.New("the part after // must be a path in the repository, without . and ..")
	}
	return nil
}

// folders reads the prefixes of a settings file.
func folders(c *document.Config) (map[string]folder, error) {
	r := map[string]folder{}
	var errs []error
	for prefix, s := range c.Sources {
		f := std
		if prefix != stdPrefix {
			var err error
			if f, err = readFolder(s.Address); err != nil {
				errs = append(errs, c.Source.Errorf(diag.Join("sources", prefix), "%v", err))
			}
		}
		if err := CheckVersion(prefix, s.Version); err != nil {
			errs = append(errs, c.Source.Errorf(diag.Join("sources", prefix)+".version", "%v", err))
		}
		f.version = s.Version
		r[prefix] = f
	}
	return r, errors.Join(errs...)
}

func readFolder(address string) (folder, error) {
	repository, dir, _ := strings.Cut(address, "//")
	repository, err := checkRepository(repository)
	dir = strings.TrimSuffix(dir, "/")
	if err == nil && dir != "." {
		err = checkPath(dir)
	}
	return folder{repository: repository, path: dir}, err
}

// CheckAddress says what is wrong with the address of a source. It does not
// quote it, as it may hold credentials by mistake.
func CheckAddress(address string) error {
	if err := document.CheckFolderAddress(address); err != nil {
		return err
	}
	_, err := readFolder(address)
	return err
}

// CheckVersion says what is wrong with the default version of a source. It can
// be empty, except for std, which has nothing else.
func CheckVersion(prefix, version string) error {
	if prefix == stdPrefix {
		if version == "" {
			return errors.New("is required")
		}
		// GitHub also serves the commits of forks under the address of the original:
		// with one, the settings of a repository could pass off any policy as std.
		if !stdVersion.MatchString(version) {
			return errors.New("must be a version such as v1.0.0, not a commit ID, which can come from a fork")
		}
		return nil
	}
	if version != "" && git.CheckVersion(version) != nil {
		return errors.New("must be the name of a tag or a full commit ID")
	}
	return nil
}

var shortName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9][A-Za-z0-9_-]*)*$`)

// isShortName reports whether s has the form of a short name or a core policy,
// without a version.
func isShortName(s string) bool {
	prefix, name, _ := strings.Cut(s, ".")
	return diag.IsName(prefix) && shortName.MatchString(name)
}

var errUnknownForm = errors.New("not a known reference: a local file starts with ./ or ../, a full address contains //, and a short name looks like std.telegram.bot@v1.0.0")

// fileName returns the file of a short name without its prefix.
func fileName(name string) string { return strings.ReplaceAll(name, ".", "-") + ".yaml" }

var stdVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

// expand turns a short name into the address it stands for. inRepository says
// that the name is in a file of a repository, which cannot use the settings.
func (l *Loader) expand(ref string, inRepository bool) (address, error) {
	full, version, hasVersion := strings.Cut(ref, "@")
	if !isShortName(full) {
		return address{}, errUnknownForm
	}
	prefix, name, _ := strings.Cut(full, ".")
	from, known := l.folders[prefix]
	switch {
	case prefix == stdPrefix:
		from = std
	case inRepository:
		return address{}, fmt.Errorf("a policy in a repository cannot use the prefix %s, as only your settings define it: use a full address", prefix)
	case !known:
		return address{}, fmt.Errorf("unknown prefix %s: it is not in sources of the settings, looked for in %s; a local file starts with ./ or ../", prefix, l.places)
	}
	if !hasVersion || version == "" {
		return address{}, errNoVersion
	}
	if err := git.CheckVersion(version); err != nil {
		return address{}, err
	}
	if prefix == stdPrefix {
		var ok bool
		if version, ok = stdTag(version); !ok {
			return address{}, errors.New("a std policy needs a version such as v1.0.0 or a full commit ID; branches and short commit IDs are not accepted")
		}
	}
	return address{from.repository, path.Join(from.path, fileName(name)), version}, nil
}

var std = folder{repository: stdRepository, path: stdFolder}

// stdTag returns the tag of a version of the std policies; a commit ID stays as
// it is.
func stdTag(version string) (tag string, ok bool) {
	switch {
	case git.IsCommit(version):
		return version, true
	case stdVersion.MatchString(version):
		return stdTags + version, true
	}
	return "", false
}
