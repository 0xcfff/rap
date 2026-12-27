package rap

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

// checkPolicy compares the policy that b names, as this party has it, with the
// copy in the profile that m is from. The copy is used, but it comes from someone
// else, and the secrets of this party go where it says. Two versions that differ
// are accepted with a warning if the secrets go to the same hosts in both.
//
// Only what b names is loaded, and never an address from the profile: that would
// let the profile choose a server to connect to. b has only what is still open in
// m. Nothing behind a pointer is read.
func (s *sealing) checkPolicy(ctx context.Context, c chain, m mergedBinding, b document.Binding) error {
	own, err := s.engine.evaluator.Chain(ctx, b)
	if err != nil {
		return err
	}
	copied, err := c.evaluator().Chain(ctx, m.binding)
	if err != nil {
		return err
	}
	if saySame(own, copied) && core(b, own) == core(m.binding, copied) {
		return nil
	}

	first := c[0].name
	values := slices.Clone(m.filled)
	for _, name := range slices.Sorted(maps.Keys(b.Parameters)) {
		v := b.Parameters[name]
		values = append(values, policy.Filled{
			Name: name, Value: v, StandIn: s.isPointer(v), Source: b.Source, Field: diag.Join("parameters", name),
		})
	}
	mine, err := s.engine.evaluator.Outline(ctx, b, values)
	if err != nil {
		return err
	}
	theirs, err := c.evaluator().Outline(ctx, m.binding, values)
	if err != nil {
		return err
	}
	name := printable(b.Policy)
	if mine.Core != theirs.Core {
		return b.Source.Errorf("policy", "%s is based on %s, but the copy in %s on %s", name, mine.Core, first, theirs.Core)
	}
	// With the defaults too: they are used in the end if nobody replaces them.
	for _, t := range [][2]policy.Target{{mine.Given, theirs.Given}, {mine.Default, theirs.Default}} {
		if !slices.Equal(t[0].Hosts, t[1].Hosts) {
			return b.Source.Errorf("policy", "the versions of %s differ in where the secrets go: to %s in the copy in %s, to %s in yours",
				name, hostList(t[1].Hosts), first, hostList(t[0].Hosts))
		}
		if policy.IsWeakerSSLMode(t[1].SSLMode, t[0].SSLMode) {
			return b.Source.Errorf("policy", "the versions of %s differ in how the server is checked: sslmode is %s in the copy in %s, %s in yours",
				name, printable(t[1].SSLMode), first, printable(t[0].SSLMode))
		}
	}
	// What the copy does not treat as a secret is written where everyone can read it.
	for _, name := range slices.Sorted(maps.Keys(b.Parameters)) {
		if isSecret, known := theirs.Secret[name]; isSecret || !known {
			continue
		}
		isSecret, known := mine.Secret[name]
		switch at := diag.Join("parameters", name); {
		case isSecret:
			return b.Source.Errorf(at, "is secret in your version of the policy, but not in the copy in %s: everyone could read it", first)
		case !known && s.isPointer(b.Parameters[name]):
			return b.Source.Errorf(at, "is not in your version of the policy, and not secret in the copy in %s: everyone could read what the pointer gives", first)
		}
	}
	where := "neither sends the secrets to a host"
	if len(mine.Given.Hosts) > 0 {
		where = "both send the secrets to " + hostList(mine.Given.Hosts)
	}
	s.engine.warn(b.Source.Errorf("policy", "your version of %s and the copy in %s differ; %s, and the recipient uses the copy", name, first, where).Error())
	return nil
}

// saySame compares two chains policy by policy. Comments and formatting are not
// part of a loaded policy.
func saySame(a, b []*policy.Loaded) bool {
	return slices.EqualFunc(a, b, func(a, b *policy.Loaded) bool {
		return equal(a.Policy.Vars, b.Policy.Vars) && equal(a.Policy.Parameters, b.Policy.Parameters)
	})
}

// core returns the core policy of a binding with its chain.
func core(b document.Binding, chain []*policy.Loaded) string {
	if len(chain) == 0 {
		return b.Policy
	}
	return chain[len(chain)-1].Policy.Extends
}

func hostList(hosts []string) string {
	if len(hosts) == 0 {
		return "no host"
	}
	var r []string
	for _, h := range hosts {
		r = append(r, printable(h))
	}
	return strings.Join(r, ", ")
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
