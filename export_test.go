package rap

import "github.com/0xcfff/rap/internal/policy"

// UseLoader makes specs independent of where policies come from.
func (e *Engine) UseLoader(l policy.Loader) { e.evaluator = policy.NewEvaluator(l) }
