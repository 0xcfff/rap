package document

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/paths"
)

// LoadBindings reads the bindings in the given files and folders, in order.
// Folders are not searched recursively; their *.yaml and *.yml files are read
// by name. IDs are unique over all paths. Other rap documents in a folder are
// checked and left out. A file given by itself must be one for bindings.
//
// An empty list and a folder without bindings can be meant so, or the path can
// be wrong: warn is called for each. It can be nil.
func LoadBindings(paths []string, warn func(message string)) ([]Binding, error) {
	l := loader{seen: map[string]string{}, warn: warn}
	if warn == nil {
		l.warn = func(string) {}
	}
	for _, path := range paths {
		l.path(path)
	}
	if err := errors.Join(l.errs...); err != nil {
		return nil, err
	}
	return l.bindings, nil
}

// LoadPolicies reads the policies in the *.yaml and *.yml files of a folder. It
// checks nothing about other documents, as they cannot have the ID of a policy.
func LoadPolicies(folder string) ([]*Policy, error) {
	info, err := os.Stat(folder)
	if err != nil {
		return nil, diag.FileError(folder, err)
	}
	if !info.IsDir() {
		return nil, &diag.Error{File: folder, Reason: "is not a folder"}
	}
	var policies []*Policy
	errs := inFolder(folder, func(file string) error {
		data, err := os.ReadFile(file)
		if err != nil {
			return diag.FileError(file, err)
		}
		roots, err := parse(file, data)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(roots, isPolicy) {
			return nil
		}
		if len(roots) > 1 {
			return severalInPolicyFile(roots)
		}
		p, err := readOne(roots[0], kindPolicy, readPolicy)
		if err == nil {
			policies = append(policies, p)
		}
		return err
	})
	return policies, errors.Join(errs...)
}

// inFolder calls read for each *.yaml and *.yml file of a folder and returns the
// problems.
func inFolder(folder string, read func(file string) error) []error {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return []error{diag.FileError(folder, err)}
	}
	var errs []error
	for _, e := range entries {
		if !paths.IsYAML(e.Name()) {
			continue
		}
		file := filepath.Join(folder, e.Name())
		// Stat follows symbolic links, as in mounted Kubernetes volumes.
		if info, err := os.Stat(file); err != nil {
			errs = append(errs, diag.FileError(file, err))
		} else if !info.IsDir() {
			if err := read(file); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

// loader collects the bindings and the problems of a run.
type loader struct {
	bindings []Binding
	seen     map[string]string // binding ID to position
	errs     []error
	warn     func(string)
	empty    int // lists without an entry
}

func (l *loader) path(path string) {
	info, err := os.Stat(path)
	if err != nil {
		l.fail(path, err)
		return
	}
	if !info.IsDir() {
		if found, ok := l.file(path); ok && !found {
			l.errs = append(l.errs, &diag.Error{File: path, Reason: "holds no PolicyBinding or PolicyBindings"})
		}
		return
	}
	bindings, problems, empty := len(l.bindings), len(l.errs), l.empty
	errs := inFolder(path, func(file string) error {
		l.file(file)
		return nil
	})
	l.errs = append(l.errs, errs...)
	// With other problems, the bindings may be in a file that cannot be read. An
	// empty list has its own warning.
	if len(l.bindings) == bindings && len(l.errs) == problems && l.empty == empty {
		l.warn((&diag.Error{File: path, Reason: "holds no bindings; folders in it are not read"}).Error())
	}
}

// fail reports an error of the file system.
func (l *loader) fail(path string, err error) {
	l.errs = append(l.errs, diag.FileError(path, err))
}

// file reads one file. It reports whether the file has a document for
// bindings, and whether it is free of problems.
func (l *loader) file(path string) (found, ok bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		l.fail(path, err)
		return false, false
	}
	roots, err := parse(path, data)
	if err != nil {
		l.errs = append(l.errs, err)
		return false, false
	}
	var p problems
	for _, r := range roots {
		f := fields{src: r.src, data: r.data, problems: &p}
		switch header(f) {
		case "": // reported
		case kindBinding:
			found = true
			l.binding(f)
		case kindBindings:
			found = true
			l.list(f)
		case kindPolicy:
			if len(roots) > 1 {
				l.errs = append(l.errs, severalInPolicyFile(roots))
				return found, false
			}
			readPolicy(f)
		case kindConfig:
			readConfig(f)
		case kindProfile: // checked by the commands that read profiles
		case kindRenderSecrets:
			f.add("kind", "is only for the built-in core.render.secrets")
		default:
			f.add("kind", "is not a kind of %s", APIVersion)
		}
	}
	if err := p.err(); err != nil {
		l.errs = append(l.errs, err)
		return found, false
	}
	return found, true
}

func (l *loader) list(f fields) {
	f.only("bindings")
	switch list := f.data["bindings"].(type) {
	case nil:
		f.add("bindings", "is required")
	case []any:
		if len(list) == 0 {
			l.empty++
			l.warn(f.problem("bindings", "is empty").Error())
		}
		for i, v := range list {
			src := f.src
			src.Prefix = fmt.Sprintf("bindings[%d]", i)
			entry := fields{src: src, problems: f.problems}
			var ok bool
			if entry.data, ok = v.(map[string]any); !ok {
				*f.problems = append(*f.problems, entry.problem("", "must be a map"))
				continue
			}
			l.binding(entry)
		}
	default:
		f.add("bindings", "must be a list")
	}
}

var bindingID = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// CheckBindingID says what is wrong with the ID of a binding.
func CheckBindingID(id string) error {
	switch {
	case id == "":
		return errors.New("is required")
	case !bindingID.MatchString(id):
		return errors.New("must be lowercase letters, digits and hyphens, starting with a letter")
	}
	return nil
}

// binding reads the fields that a PolicyBinding and an entry of a list share.
func (l *loader) binding(f fields) {
	f.only("id", "policy", "parameters", "resolve", "metadata")
	b := Binding{
		Source:     f.src,
		Base:       f.src.File,
		ID:         f.text("id"),
		Policy:     f.text("policy"),
		Parameters: f.object("parameters"),
		Metadata:   f.object("metadata"),
	}
	if resolve, ok := f.data["resolve"]; ok {
		if resolve != "full" && resolve != "partial" {
			f.add("resolve", "must be full or partial")
		}
		b.Partial = resolve == "partial"
	}
	if b.ID != "" {
		if err := CheckBindingID(b.ID); err != nil {
			f.add("id", "%v", err)
		} else if first, ok := l.seen[b.ID]; ok {
			f.add("id", "is already used at %s", first)
		} else {
			l.seen[b.ID] = fmt.Sprintf("%s:%d", f.src.File, f.problem("id", "").Line)
		}
	}
	l.bindings = append(l.bindings, b)
}
