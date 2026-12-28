package rap

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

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
//
// given is b as the caller made it: a value in it that is left out in b can be one
// for a host in the own version only.
func (s *sealing) checkPolicy(ctx context.Context, c chain, m mergedBinding, given, b document.Binding) error {
	own, err := s.engine.evaluator.Chain(ctx, b)
	if err != nil {
		return err
	}
	copied, err := c.evaluator().Chain(ctx, m.binding)
	if err != nil {
		return err
	}
	first, name := c[0].name, diag.Printable(b.Policy)
	if mine, theirs := policyID(b, own), policyID(m.binding, copied); mine != theirs {
		return b.Source.Errorf("policy", "%s has the ID %s, but the policy in %s has the ID %s: they are different policies", name, mine, first, diag.Printable(theirs))
	}
	if saySame(own, copied) && core(b, own) == core(m.binding, copied) {
		return nil
	}

	values := slices.Clone(m.filled)
	for _, name := range slices.Sorted(maps.Keys(b.Parameters)) {
		v := b.Parameters[name]
		values = append(values, policy.Filled{
			Name: name, Value: v, StandIn: !s.isReadable(v), Source: b.Source, Field: diag.Join("parameters", name),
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
				name, diag.Printable(t[1].SSLMode), first, diag.Printable(t[0].SSLMode))
		}
	}
	conflicts, err := s.targetConflicts(ctx, s.engine.evaluator, b, values, given, theirs)
	if err == nil {
		err = inOrder(conflicts)
	}
	if err != nil {
		return err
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

// targetConflicts returns an error for each value in given that would send the
// secrets to other hosts than the final one in filled, or that would check the
// server more strictly, by the name of the variable. e finds the policy of b, and
// final is what filled gives. A pointer is not read, so it is not compared, and
// neither is a secret in filled: openHosts reports that.
func (s *sealing) targetConflicts(ctx context.Context, e *policy.Evaluator, b document.Binding, filled []policy.Filled, given document.Binding, final *policy.Outline) (map[string]error, error) {
	values, differing := slices.Clone(filled), []policy.Filled{}
	for i, f := range values {
		mine, ok := given.Parameters[f.Name]
		if !ok || f.Secret || !s.isReadable(mine) || reflect.DeepEqual(mine, f.Value) {
			continue
		}
		differing = append(differing, f)
		values[i].Value, values[i].Source, values[i].Field = mine, given.Source, diag.Join("parameters", f.Name)
	}
	if len(differing) == 0 {
		return nil, nil
	}
	yours, err := e.Outline(ctx, b, values)
	if err != nil {
		return nil, err
	}
	conflicts := map[string]error{}
	add := func(vars map[string]bool, format, theirs, mine string) {
		for _, f := range differing {
			if vars[f.Name] {
				conflicts[f.Name] = given.Source.Errorf(diag.Join("parameters", f.Name), format, f.Source.File, theirs, mine)
			}
		}
	}
	// With the defaults too: they are used in the end if nobody replaces them.
	for _, t := range [][2]policy.Target{{final.Default, yours.Default}, {final.Given, yours.Given}} {
		if policy.IsWeakerSSLMode(t[0].SSLMode, t[1].SSLMode) {
			add(yours.SSLModeVars, "differs from the final value in %s in how the server is checked: sslmode is %s with that one, %s with yours",
				diag.Printable(t[0].SSLMode), diag.Printable(t[1].SSLMode))
		}
		if !slices.Equal(t[0].Hosts, t[1].Hosts) {
			add(yours.HostVars, "differs from the final value in %s in where the secrets go: to %s with that one, to %s with yours",
				hostList(t[0].Hosts), hostList(t[1].Hosts))
		}
	}
	return conflicts, nil
}

// inOrder joins errors by the names of their variables.
func inOrder(errs map[string]error) error {
	var r []error
	for _, name := range slices.Sorted(maps.Keys(errs)) {
		r = append(r, errs[name])
	}
	return errors.Join(r...)
}

// warnOfTarget warns if values of the earlier profiles decide about the hosts for
// the secrets of b, or weaken the check of the server, and neither the policy of
// this party nor a value in given, which is b as the caller made it, says the
// same. result is what comes out. openHosts reports values that are secret.
func (s *sealing) warnOfTarget(ctx context.Context, m mergedBinding, b, given document.Binding, result *policy.Outline) error {
	own, err := s.engine.evaluator.Outline(ctx, b, nil)
	if err != nil {
		return err
	}
	var files, unused []string
	for _, f := range m.filled {
		mine, isGiven := given.Parameters[f.Name]
		if f.Secret || isGiven && s.isReadable(mine) { // targetConflicts compared the latter
			continue
		}
		if own.SSLModeVars[f.Name] && policy.IsWeakerSSLMode(result.Given.SSLMode, policy.StrictSSLMode) {
			s.engine.warn(b.Source.Errorf("policy", "the server that gets the secrets of this binding is checked with sslmode %s only: the value in %s says so, and your policy leaves it open",
				diag.Printable(result.Given.SSLMode), f.Source.File).Error())
		}
		if !own.HostVars[f.Name] {
			continue
		}
		if !slices.Contains(files, f.Source.File) {
			files = append(files, f.Source.File)
		}
		if isGiven {
			unused = append(unused, f.Name)
		}
	}
	if len(files) == 0 {
		return nil
	}
	text := ""
	if len(unused) > 0 {
		text = fmt.Sprintf("; what your pointer for %s gives is neither compared nor used", strings.Join(unused, ", "))
	}
	s.engine.warn(b.Source.Errorf("policy", "the secrets that this binding adds go to %s: values in %s say so, and your policy leaves it open%s",
		hostList(result.Given.Hosts), strings.Join(files, ", "), text).Error())
	return nil
}

// policyID returns the ID of the policy that b names, with its chain.
func policyID(b document.Binding, chain []*policy.Loaded) string {
	if len(chain) == 0 {
		return b.Policy
	}
	return chain[0].Policy.ID
}

// saySame compares two chains policy by policy. Comments and formatting are not
// part of a loaded policy, and a title says nothing about access.
func saySame(a, b []*policy.Loaded) bool {
	return slices.EqualFunc(a, b, func(a, b *policy.Loaded) bool {
		return a.Policy.ID == b.Policy.ID && equal(a.Policy.Vars, b.Policy.Vars) && equal(a.Policy.Parameters, b.Policy.Parameters)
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
		r = append(r, diag.Printable(h))
	}
	return strings.Join(r, ", ")
}

func equal[V any](a, b map[string]V) bool {
	return len(a) == 0 && len(b) == 0 || reflect.DeepEqual(a, b)
}
