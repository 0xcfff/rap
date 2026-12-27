package rap

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strconv"
	"strings"
	"unicode"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

// checkPolicy makes sure that a binding names the policy that its counterpart
// in the profile has, and compares the profile's copies with the policies that
// are available here.
func (s *sealing) checkPolicy(ctx context.Context, c chain, m mergedBinding, b document.Binding) error {
	same := b.Policy == m.resolvedFrom || b.Policy == m.binding.Policy
	if !same && !policy.IsCore(b.Policy) {
		own, err := s.engine.evaluator.Load(ctx, b.Policy, policy.Address{Path: b.Source.File})
		same = err == nil && own.Address.Repository != "" && own.Address.String() == m.binding.Policy
	}
	if !same {
		return b.Source.Errorf("policy", "must be that of the binding in %s: %s", c[0].name, printable(m.resolvedFrom))
	}
	return s.comparePolicies(ctx, c, m, b)
}

// comparePolicies follows the policies of a binding and their copies in the
// profile side by side. The copies are used, but they come from someone else,
// and the secrets of this party go where they say. A difference is an error. A
// copy that was not compared gives a warning, unless it is that of a local
// policy that does not exist here: nobody else can be expected to have it.
//
// Nothing is downloaded from an address that only the profile names: it would
// let the profile choose a server to connect to.
func (s *sealing) comparePolicies(ctx context.Context, c chain, m mergedBinding, b document.Binding) error {
	copies, err := c.evaluator().Chain(ctx, m.binding)
	if err != nil {
		return err
	}
	different := b.Source.Errorf("policy", "the copy of this policy in %s says something else than the policy itself", c[0].name)
	if !sameParent(b.Policy, m.binding.Policy) {
		return different
	}
	// The next policy here is ref, as written in the file from. It is empty if
	// the one before could not be loaded.
	ref, from := b.Policy, policy.Address{Path: b.Source.File}
	fromGit := false // what a policy from Git extends is from Git too, whatever the profile calls it
	for _, copied := range copies {
		address := copied.Address.String()
		fromGit = fromGit || !policy.IsLocal(address) || ref != "" && !policy.IsLocal(ref)
		var own *policy.Loaded
		reason := errors.New("the policy that extends it could not be loaded")
		if ref != "" {
			own, reason = s.engine.evaluator.Load(ctx, ref, from)
		}
		compared := own != nil
		if own == nil && s.engine.loader.IsCached(address) {
			if own, err = s.engine.evaluator.Load(ctx, address, policy.Address{}); err != nil {
				own = nil
			}
			// If ref is known, it may mean another policy than address.
			compared = own != nil && ref == ""
		}
		isMissing := ref == "" || errors.Is(reason, fs.ErrNotExist)
		if !compared && (fromGit || !isMissing) {
			s.engine.warn(b.Source.Errorf("policy", "the copy of %s in %s is used, but cannot be compared with the policy itself: %v", printable(address), c[0].name, reason).Error())
		}
		if own == nil {
			ref = ""
			continue
		}
		if !equal(own.Policy.Vars, copied.Policy.Vars) || !equal(own.Policy.Parameters, copied.Policy.Parameters) ||
			!sameParent(own.Policy.Extends, copied.Policy.Extends) {
			return different
		}
		ref, from = own.Policy.Extends, own.Address
	}
	return nil
}

// sameParent compares two references as far as their text allows: only core
// policies are always called the same.
func sameParent(a, b string) bool {
	return a == b || !policy.IsCore(a) && !policy.IsCore(b)
}

// printable quotes a text from a profile if a terminal could act on it.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}

func equal[V any](a, b map[string]V) bool {
	return len(a) == 0 && len(b) == 0 || reflect.DeepEqual(a, b)
}
