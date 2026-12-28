package policy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// IsLocal reports whether ref is a path relative to the file that contains it.
func IsLocal(ref string) bool { return strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, "../") }

// missingFile is an fs.ErrNotExist for the file that it names.
type missingFile string

func (m missingFile) Error() string { return "file " + string(m) + " does not exist" }

func (missingFile) Is(target error) bool { return target == fs.ErrNotExist }

// LocalLoader loads policies named by a path that starts with ./ or ../. It
// refuses every other form of reference.
type LocalLoader struct{}

func (LocalLoader) Load(ctx context.Context, ref string, from Address) (*Loaded, error) {
	switch {
	case from.Repository != "", !IsLocal(ref) && (strings.Contains(ref, "@") || strings.Contains(ref, "//")):
		return nil, errors.New("not a local file: policies from Git repositories need another loader")
	case !IsLocal(ref):
		return nil, errors.New("not a known reference: a local file starts with ./ or ../, and everything remote needs a version")
	}
	file := filepath.Join(filepath.Dir(from.Path), filepath.FromSlash(ref))
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, missingFile(file)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read file %s: %w", file, diag.FileCause(err))
	}
	p, err := document.ReadPolicy(file, data)
	if err != nil {
		return nil, err
	}
	info, _ := os.Stat(file) // nil if the file has just gone
	return &Loaded{Address: Address{Path: file}, Policy: p, Info: info}, nil
}
