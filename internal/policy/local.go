package policy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/0xcfff/rap/internal/document"
)

// LocalLoader loads policies named by a path that starts with ./ or ../. It
// refuses every other form of reference.
type LocalLoader struct{}

func (LocalLoader) Load(ctx context.Context, ref string, from Address) (*Loaded, error) {
	isLocal := strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, "../")
	switch {
	case from.Repository != "", !isLocal && (strings.Contains(ref, "@") || strings.Contains(ref, "//")):
		return nil, errors.New("policies from Git repositories are not supported yet")
	case !isLocal:
		return nil, errors.New("not a known reference: a local file starts with ./ or ../, and everything remote needs a version")
	}
	file := filepath.Join(filepath.Dir(from.Path), filepath.FromSlash(ref))
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("file %s does not exist", file)
	}
	if err != nil {
		if p := (*fs.PathError)(nil); errors.As(err, &p) {
			err = p.Err // without the path, which is in the message already
		}
		return nil, fmt.Errorf("cannot read file %s: %w", file, err)
	}
	p, err := document.ReadPolicy(file, data)
	if err != nil {
		return nil, err
	}
	return &Loaded{Address: Address{Path: file}, Policy: p}, nil
}
