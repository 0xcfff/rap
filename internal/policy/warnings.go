package policy

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
)

// findings are what Warnings needs to know about a binding or policy and what its public
// fields do not tell.
type findings struct {
	// unused are the variables that policies of the chain declare and never use.
	unused []error
	// policies are those of the chain, without the core policy.
	policies []*Loaded
	// requests are those that the binding can match, as far as they are known.
	requests []request
	// isEmpty is set for a binding to core.render.secrets that names no secret.
	isEmpty bool
}

// request is what can be sent to one host with the secret of a binding.
type request struct {
	host    string // see normalHost
	methods []string
	paths   []string
}

// Warnings returns what is no error in any single binding, but makes the result
// of all of them wrong or shows a mistake:
//
//   - a variable that a policy of a binding declares and never uses, wherever in
//     the chain the policy is,
//   - two bindings that can match the same request, so that nobody can tell which
//     secret belongs into it,
//   - two different policies with the same ID that different bindings use, also
//     through extends; two versions of one file in Git are not different,
//   - a binding to core.render.secrets without parameters.
//
// described are policies without a binding, for the first and the third. It
// leaves out values that are stand-ins, secret or still open, and does not print
// any of them.
func Warnings(bindings []*ResolvedBinding, described ...*Description) []error {
	var warnings []error
	seen := map[string]bool{} // several bindings can have the same policy
	add := func(err error) {
		if !seen[err.Error()] {
			seen[err.Error()] = true
			warnings = append(warnings, err)
		}
	}
	owners := map[string][]user{} // by policy ID, each file once
	// ofChain is for the policies of one binding, or of none if binding is empty.
	ofChain := func(f findings, binding string) {
		for _, p := range f.policies {
			id := p.Policy.ID
			if slices.ContainsFunc(owners[id], func(o user) bool { return o.policy.sameFile(p) }) {
				continue
			}
			for _, o := range owners[id] {
				users := ""
				if binding != "" && o.binding != "" {
					users = fmt.Sprintf(": binding %q uses this policy, and binding %q that one", binding, o.binding)
				}
				add(p.Policy.Source.Errorf("id", "is also the ID of %s%s", diag.Printable(o.policy.Address.String()), users))
			}
			owners[id] = append(owners[id], user{p, binding})
		}
		for _, err := range f.unused {
			add(err)
		}
	}
	for _, d := range described {
		ofChain(d.findings, "")
	}
	for i, b := range bindings {
		ofChain(b.findings, b.ID)
		if b.findings.isEmpty {
			add(b.Source.Errorf("", "has no parameters: without them, a binding to %s gives templates nothing", RenderSecrets))
		}
		for _, other := range bindings[:i] {
			if shared := overlaps(other.findings.requests, b.findings.requests); len(shared) > 0 {
				at := ""
				if !other.Source.InCode {
					at = " at " + other.Source.Position()
				}
				add(b.Source.Errorf("", "binding %q and binding %q%s can match the same request: %s", b.ID, other.ID, at, strings.Join(shared, "; ")))
			}
		}
	}
	return warnings
}

// user is a policy with the first binding that uses it, if any.
type user struct {
	policy  *Loaded
	binding string
}

// sameFile reports whether two policies are one file, whatever its version, and
// whether its path is relative, absolute or leads through a link.
func (l *Loaded) sameFile(other *Loaded) bool {
	return l.Address.file() == other.Address.file() || l.Info != nil && other.Info != nil && os.SameFile(l.Info, other.Info)
}

// file returns the address without the version. That of a carried policy is
// whole in Path.
func (a Address) file() string {
	path := a.Path
	if i := strings.LastIndex(path, "@"); i >= 0 && strings.Contains(path, "//") {
		path = path[:i]
	}
	if a.Repository == "" {
		return path
	}
	return a.Repository + "//" + path
}

// requests returns what the parameters of an HTTP policy say about requests.
// Every other policy has none.
func (l *level) requests(params map[string]*value) []request {
	// A parameter is secret as a whole if a secret feeds a part of it.
	known := func(name string) *value {
		if p := params[name]; p != nil && p.canCheck() && !p.isSecret(l.vars) {
			return p
		}
		return nil
	}
	var r []request
	for _, host := range knownTexts(known("hosts")) {
		r = append(r, request{normalHost(host), knownTexts(known(methodsVar.name)), knownTexts(known(pathsVar.name))})
	}
	if rules := known("rules"); rules != nil {
		for _, rule := range rules.items {
			for _, host := range knownTexts(rule.fields["host"]) {
				r = append(r, request{normalHost(host), knownTexts(rule.fields[methodsVar.name]), tokenPaths(rule)})
			}
		}
	}
	return r
}

// knownTexts returns the text v, or those in the list v, without what is not
// known. v can be nil.
func knownTexts(v *value) []string {
	if v == nil || !v.canCheck() {
		return nil
	}
	if s, ok := v.scalar.(string); ok && v.kind == scalar {
		return []string{s}
	}
	var r []string
	for _, item := range v.items {
		if s, ok := item.scalar.(string); ok && item.kind == scalar && item.canCheck() {
			r = append(r, s)
		}
	}
	return r
}

const defaultPort = 443

// normalHost gives hosts that mean the same the same text: in lower case and
// without the port of HTTPS.
func normalHost(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String()
	}
	if ip, err := netip.ParseAddrPort(host); err == nil {
		if ip.Port() == defaultPort {
			return ip.Addr().String()
		}
		return ip.String()
	}
	name, port, hasPort := strings.Cut(strings.ToLower(host), ":")
	if n, err := strconv.Atoi(port); hasPort && err == nil && n != defaultPort {
		return name + ":" + strconv.Itoa(n)
	}
	return name
}

// overlaps describes the requests that are in both lists, one text for each
// host.
func overlaps(a, b []request) []string {
	type shared struct{ host, methods, paths string }
	var r []string
	seen := map[shared]bool{}
	for _, x := range a {
		for _, y := range b {
			if x.host != y.host {
				continue
			}
			methods, paths := both(x.methods, y.methods, commonMethod), both(x.paths, y.paths, commonPath)
			if len(methods) == 0 || len(paths) == 0 {
				continue
			}
			s := shared{x.host, some("method", "*", methods), some("path", "/*", paths)}
			if !seen[s] {
				seen[s] = true
				r = append(r, fmt.Sprintf("%s, %s, %s", s.host, s.methods, s.paths))
			}
		}
	}
	return r
}

// both returns what the patterns of two lists have in common, each once. common
// returns "" for two patterns that exclude each other.
func both(a, b []string, common func(a, b string) string) []string {
	var r []string
	for _, x := range a {
		for _, y := range b {
			if c := common(x, y); c != "" && !slices.Contains(r, c) {
				r = append(r, c)
			}
		}
	}
	return r
}

func commonMethod(a, b string) string {
	switch {
	case a == b || b == "*":
		return a
	case a == "*":
		return b
	}
	return ""
}

// commonPath returns the narrower one of two paths if it is, or with some token
// can be, part of the other.
func commonPath(a, b string) string {
	switch {
	case covers(b, a):
		return a
	case covers(a, b):
		return b
	}
	return ""
}

// some lists a few names for a message. all is the one that means every name.
func some(kind, all string, names []string) string {
	const most = 3
	switch {
	case slices.Contains(names, all):
		return "any " + kind
	case len(names) == 1:
		return kind + " " + names[0]
	case len(names) > most:
		return fmt.Sprintf("%ss %s and %d more", kind, strings.Join(names[:most], ", "), len(names)-most)
	}
	return kind + "s " + strings.Join(names, ", ")
}
