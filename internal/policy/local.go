package policy

import (
	"context"

	"github.com/0xcfff/rap/internal/diag"
)

// LocalLoader loads policies named by a path that starts with ./ or ../. It
// refuses every other form of reference.
type LocalLoader struct{}

func (LocalLoader) Load(ctx context.Context, ref string, from Address) (*Loaded, error) {
	return nil, diag.NotImplemented("loading local policies")
}
