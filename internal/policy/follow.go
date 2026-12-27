package policy

import (
	"context"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// Follow loads the chain of a policy and evaluates nothing. ref is relative to
// the current folder.
func (e *Evaluator) Follow(ctx context.Context, ref string) error {
	_, _, _, err := e.load(ctx, ref, origin{source: diag.Source{File: ref}}, Address{})
	return err
}

// FollowBinding does the same for the policy of a binding.
func (e *Evaluator) FollowBinding(ctx context.Context, b document.Binding) error {
	_, _, _, err := e.load(ctx, b.Policy, origin{b.Source, "policy"}, Address{Path: b.Source.File})
	return err
}
