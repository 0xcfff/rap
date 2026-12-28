package rap

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

// FindPolicy looks for the policy with an ID in the *.yaml and *.yml files of
// the folders, by default the current one, and returns a reference to it: for
// Describe, and for Binding.Policy with an empty Dir. It is a relative path that
// is valid as long as the current folder stays the same.
//
// It does not look into folders below them, and fails if the ID is used twice or
// a file cannot be read. A core policy is found without a folder. For a policy in
// a repository use its reference, such as "std.telegram.bot@v1.0.0": it needs a
// version, which an ID does not have.
func (e *Engine) FindPolicy(id string, folders ...string) (ref string, err error) {
	if policy.IsCore(id) {
		return id, nil
	}
	if len(folders) == 0 {
		folders = []string{"."}
	}
	var found *document.Policy
	for _, folder := range folders {
		policies, err := document.LoadPolicies(folder)
		if err != nil {
			return "", err
		}
		for _, p := range policies {
			switch {
			case p.ID != id || found != nil && sameFile(p.Source.File, found.Source.File):
			case found != nil:
				return "", p.Source.Errorf("id", "is also the ID of %s", found.Source.File)
			default:
				found = p
			}
		}
	}
	if found == nil {
		return "", fmt.Errorf("no policy with the ID %s in %s; folders in them are not read", id, strings.Join(folders, ", "))
	}
	return localReference(found.Source.File)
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
	here, err := os.Getwd()
	if err != nil {
		return "", errors.New("the current folder cannot be read")
	}
	path, err := filepath.Abs(file)
	if err == nil {
		path, err = filepath.Rel(here, path)
	}
	if err != nil {
		return "", &diag.Error{File: file, Reason: "cannot be named from the current folder"}
	}
	if path = filepath.ToSlash(path); !policy.IsLocal(path) {
		path = "./" + path
	}
	return path, nil
}
