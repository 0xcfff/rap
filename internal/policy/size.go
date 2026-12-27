package policy

import (
	"errors"
	"fmt"
)

// maxParameters limits what the parameters of a policy may grow to, counted in
// bytes of text and parts. Without it a few small policies that each use a
// variable twice would fill the memory.
const maxParameters = 1 << 20

// checkSize reports whether fill would make the parameters too large. It counts
// before anything is built.
func (l *level) checkSize(values map[string]*value) error {
	sizes := make(map[string]int, len(values))
	for name, v := range values {
		sizes[name] = v.size(nil)
	}
	total := 0
	for _, p := range l.params {
		if total += p.size(sizes); total > maxParameters {
			return errors.New("the parameters grow too large by using variables again and again")
		}
	}
	return nil
}

// size counts v with its references replaced by values of the given sizes. It
// stops soon after maxParameters.
func (v *value) size(sizes map[string]int) int {
	if v.kind == reference {
		return max(1, sizes[v.name])
	}
	total := 1
	if v.kind == scalar {
		if s, ok := v.scalar.(string); ok {
			total += len(s)
		} else {
			total += len(fmt.Sprint(v.scalar))
		}
	}
	for _, c := range v.children() {
		if total += c.size(sizes); total > maxParameters {
			break
		}
	}
	return total
}
