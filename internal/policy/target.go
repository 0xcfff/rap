package policy

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/0xcfff/rap/internal/document"
)

// Target is where the secrets of a binding go. What is not known is written as
// its expression, such as "{{ .region }}.example.com".
type Target struct {
	// Hosts have their port, except that of HTTPS. They are sorted, each once.
	// A policy for templates has none.
	Hosts []string
	// SSLMode is empty for every core policy but that for PostgreSQL.
	SSLMode string
}

// Outline is what a chain of policies does with the values of a binding, for
// comparing it with another version of the same chain.
type Outline struct {
	Core string // the core policy
	// Given is the target with only the values that were given, and Default that
	// with the defaults of all other variables. A later party can still replace
	// those: two versions agree only if both are the same.
	Given, Default Target
	// HostVars are the variables of the policy that are a part of a host or port.
	HostVars map[string]bool
	// SSLModeVars are those that are a part of Target.SSLMode.
	SSLModeVars map[string]bool
	// UseVars are those that decide what the secrets are used for at a host: the
	// variables in each path and query name of an HTTP policy, and in the database
	// of PostgreSQL. The keys are fields such as "rules[0].in[1].path".
	UseVars map[string]map[string]bool
	// Secret says for each variable of the policy whether it is secret.
	Secret map[string]bool
}

// Outline evaluates the policy of a binding with values from filled. A value for
// a variable that this version does not have is left out. One that is secret or
// a stand-in stays an expression, so the result can be shown.
func (e *Evaluator) Outline(ctx context.Context, b document.Binding, filled []Filled) (*Outline, error) {
	_, l, err := e.open(ctx, b.Policy, origin{b.Source, "policy"}, Address{Path: b.Base})
	if err != nil {
		return nil, err
	}
	o := &Outline{Core: l.core.name, HostVars: l.hostVars(), UseVars: l.useVars(), SSLModeVars: map[string]bool{}, Secret: map[string]bool{}}
	if l.core.anyName {
		return o, nil
	}
	if l.core == postgresPolicy {
		l.params["sslmode"].references(func(ref *value) { o.SSLModeVars[ref.name] = true })
	}
	values, hasValue := map[string]*value{}, map[string]bool{}
	for _, f := range filled {
		open := l.vars[f.Name]
		if open == nil {
			continue
		}
		hasValue[f.Name] = true
		if f.Secret || f.StandIn || open.Secret {
			continue
		}
		v, err := newValue(origin{f.Source, f.Field}, f.Value, nil)
		if err != nil {
			return nil, err
		}
		if err := v.checkType(open.Type, nil); err != nil {
			return nil, err
		}
		values[f.Name] = v
	}
	id := &value{origin: origin{b.Source, "id"}, scalar: b.ID}
	if o.Given, err = l.target(values, id); err != nil {
		return nil, err
	}
	for name, v := range l.vars {
		o.Secret[name] = v.Secret
		if !hasValue[name] && v.fallback != nil {
			values[name] = v.fallback
		}
	}
	o.Default, err = l.target(values, id)
	return o, err
}

// hostVars returns the variables that target puts into Hosts.
func (l *level) hostVars() map[string]bool {
	r := map[string]bool{}
	add := func(v *value) {
		if v != nil {
			v.references(func(ref *value) { r[ref.name] = true })
		}
	}
	if l.core == postgresPolicy {
		add(l.params["host"])
		add(l.params["port"])
	}
	add(l.params["hosts"])
	for _, rule := range entries(l.params["rules"]) {
		add(hostOf(rule))
	}
	return r
}

// useVars returns Outline.UseVars.
func (l *level) useVars() map[string]map[string]bool {
	r := map[string]map[string]bool{}
	add := func(field string, v *value) {
		if v == nil {
			return
		}
		v.references(func(ref *value) {
			if r[field] == nil {
				r[field] = map[string]bool{}
			}
			r[field][ref.name] = true
		})
	}
	// each calls f for the items of a list, or adds the expression in its place.
	each := func(field string, v *value, f func(field string, item *value)) {
		if v == nil || v.kind != array {
			add(field, v)
			return
		}
		for i, item := range v.items {
			f(fmt.Sprintf("%s[%d]", field, i), item)
		}
	}
	add("database", l.params["database"])
	each(pathsVar.name, l.params[pathsVar.name], add)
	each("rules", l.params["rules"], func(field string, rule *value) {
		if rule.kind != object {
			add(field, rule)
			return
		}
		each(field+"."+pathsVar.name, rule.fields[pathsVar.name], add)
		each(field+".in", rule.fields["in"], func(field string, place *value) {
			if place.kind != object {
				add(field, place)
				return
			}
			add(field+".query", place.fields["query"])
			add(field+".path", place.fields["path"])
		})
	})
	return r
}

func (l *level) target(values map[string]*value, id *value) (Target, error) {
	params, err := l.put(values, id)
	if err != nil {
		return Target{}, err
	}
	var t Target
	if l.core == postgresPolicy {
		// PostgreSQL takes a list of hosts in one text.
		for host := range strings.SplitSeq(shownText(params["host"]), ",") {
			if !strings.HasPrefix(host, "/") { // not the folder of a socket
				host = strings.ToLower(host)
			}
			t.Hosts = append(t.Hosts, net.JoinHostPort(host, shownText(params["port"])))
		}
		t.SSLMode = shownText(params["sslmode"])
	}
	for _, host := range entries(params["hosts"]) {
		t.Hosts = append(t.Hosts, httpHost(host))
	}
	for _, rule := range entries(params["rules"]) {
		if host := hostOf(rule); host != nil {
			t.Hosts = append(t.Hosts, httpHost(host))
		}
	}
	slices.Sort(t.Hosts)
	t.Hosts = slices.Compact(t.Hosts)
	return t, nil
}

// hostOf returns the host of a rule, nil without one. An expression in place of
// a rule is returned as it is.
func hostOf(rule *value) *value {
	if rule.kind == object {
		return rule.fields["host"]
	}
	return rule
}

// entries returns the items of a list, or the expression in place of a list.
func entries(v *value) []*value {
	switch {
	case v == nil:
		return nil
	case v.kind == array:
		return v.items
	}
	return []*value{v}
}

func httpHost(v *value) string {
	if v.isOpen() {
		return shownText(v)
	}
	return normalHost(shownText(v))
}

func shownText(v *value) string { return fmt.Sprint(v.plain()) }

// StrictSSLMode is the only mode that makes sure that the server is the right one.
const StrictSSLMode = "verify-full"

// IsWeakerSSLMode reports whether mode checks less than than. A mode that is
// still open can become any.
func IsWeakerSSLMode(mode, than string) bool {
	return mode != than && (!slices.Contains(sslModes, mode) || slices.Index(sslModes, mode) < slices.Index(sslModes, than))
}
