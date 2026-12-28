// Package paths has the few rules about paths that several packages
// need. It imports none of them.
package paths

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Here returns the current folder without symbolic links. os.Getwd takes $PWD,
// which a shell sets to the path with the links that it was reached through.
// From there "../x" is another file than for the system, which goes up from the
// real folder.
func Here() (string, error) {
	here, err := os.Getwd()
	if err == nil {
		here, err = filepath.EvalSymlinks(here)
	}
	if err != nil {
		return "", errors.New("the current folder cannot be read")
	}
	return here, nil
}

// Abs makes a path absolute, so that it names the same file as before. Use it
// in place of filepath.Abs, which starts at $PWD. It does not clean the path:
// "link/.." is not the folder of the link.
func Abs(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	here, err := Here()
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(here, string(filepath.Separator)) + string(filepath.Separator) + path, nil
}

// Rel returns the path of a file from the current folder, for messages and
// references. Unlike Abs it cleans the path, as filepath.Rel does: use it only for
// a path that has no ".." after a link, such as one that is clean already.
func Rel(path string) (string, error) {
	here, err := Here()
	if err != nil {
		return "", err
	}
	if path, err = Abs(path); err != nil {
		return "", err
	}
	return filepath.Rel(here, path)
}

// IsYAML reports whether a file in a folder counts as YAML, by its name.
func IsYAML(name string) bool {
	ext := filepath.Ext(name)
	return ext == ".yaml" || ext == ".yml"
}
