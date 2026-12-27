package policy

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// corePolicy is a built-in policy. To add one, add it to corePolicies.
type corePolicy struct {
	name    string
	vars    []coreVariable
	anyName bool // takes any names, all secret, and cannot be extended
}

type coreVariable struct {
	name   string
	typ    document.Type
	secret bool
	def    any // nil if required; {{ .id }} can be used
	// check looks at a value of the right type that is known.
	check func(*value) error
}

var (
	methodsVar     = coreVariable{name: "methods", typ: document.List, def: []any{"*"}, check: checkMethods}
	pathsVar       = coreVariable{name: "paths", typ: document.List, def: []any{"/*"}, check: checkPaths}
	requireVar     = coreVariable{name: "require", typ: document.Boolean, def: true}
	hostsVar       = coreVariable{name: "hosts", typ: document.List, check: checkHosts}
	placeholderVar = coreVariable{name: "placeholder", typ: document.String, def: "rap-{{ .id }}-placeholder", check: checkPlaceholder}
)

var corePolicies = []*corePolicy{
	{name: "core.http.bearer", vars: []coreVariable{
		{name: "token", typ: document.String, secret: true},
		hostsVar,
		{name: "header", typ: document.String, def: "Authorization", check: checkHeader},
		{name: "prefix", typ: document.String, def: "Bearer ", check: checkOneLine},
		methodsVar, pathsVar, requireVar, placeholderVar,
	}},
	{name: "core.http.basic", vars: []coreVariable{
		{name: "username", typ: document.String},
		{name: "password", typ: document.String, secret: true},
		hostsVar, methodsVar, pathsVar, requireVar, placeholderVar,
	}},
	{name: "core.http.token", vars: []coreVariable{
		{name: "token", typ: document.String, secret: true},
		{name: "rules", typ: document.List, check: checkRules},
		placeholderVar,
	}},
	{name: RenderSecrets, anyName: true},
}

func findCore(ref string) (*corePolicy, error) {
	if strings.Contains(ref, "@") {
		return nil, errors.New("a core policy has no version")
	}
	for _, c := range corePolicies {
		if c.name == ref {
			return c, nil
		}
	}
	return nil, errors.New("unknown core policy")
}

// level returns the core policy as the start of a chain: every parameter is an
// open variable.
func (c *corePolicy) level() *level {
	l := &level{core: c, params: map[string]*value{}, vars: map[string]*variable{}, closed: map[string]string{}}
	at := origin{source: diag.Source{File: c.name}}
	for _, v := range c.vars {
		open := &variable{Variable: Variable{Name: v.name, Type: v.typ, Secret: v.secret}}
		if v.def != nil {
			def, err := newValue(at.key(v.name), v.def, (&expressions{}).parse)
			if err != nil {
				panic(err) // a mistake in corePolicies
			}
			open.fallback = def
		}
		l.vars[v.name] = open
		l.params[v.name] = &value{origin: at.key(v.name), kind: reference, name: v.name, secret: v.secret}
	}
	return l
}

// check looks at all parameters, as far as they are known.
func (c *corePolicy) check(params map[string]*value) error {
	var errs []error
	for _, v := range c.vars {
		if p := params[v.name]; v.check != nil && p.canCheck() {
			errs = append(errs, v.check(p))
		}
	}
	return errors.Join(errs...)
}

// The checks name the field and never the value: it can come from a secret.

func checkMethods(v *value) error {
	return errors.Join(checkEach(v, checkMethod), checkStar(v))
}

func checkMethod(v *value) error {
	if s := v.scalar.(string); s != "*" && !isToken(s) {
		return v.errorf("not a valid HTTP method")
	}
	return nil
}

func checkStar(v *value) error {
	isStar := func(m *value) bool { return m.kind == scalar && m.scalar == "*" }
	if len(v.items) > 1 && slices.ContainsFunc(v.items, isStar) {
		return v.errorf("* cannot be mixed with other methods")
	}
	return nil
}

func checkPaths(v *value) error { return checkEach(v, checkPath) }

func checkPath(v *value) error {
	s := v.scalar.(string)
	if !strings.HasPrefix(s, "/") {
		return v.errorf("a path must start with /")
	}
	if strings.Contains(strings.TrimSuffix(s, "/*"), "*") {
		return v.errorf("* can only be the last part of a path, as in /x/*")
	}
	return nil
}

func checkHosts(v *value) error { return checkEach(v, checkHost) }

func checkHost(v *value) error {
	s := v.scalar.(string)
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	if _, err := netip.ParseAddrPort(s); err == nil {
		return nil
	}
	name, port, hasPort := strings.Cut(s, ":")
	if hasPort {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return v.errorf("not a valid host: use a name such as api.example.com, optionally with a port")
		}
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || strings.ContainsFunc(label, func(r rune) bool { return !isAlphanumeric(r) && r != '-' && r != '_' }) {
			return v.errorf("not a valid host: use a name such as api.example.com, without scheme, path or *")
		}
	}
	return nil
}

func checkHeader(v *value) error {
	if !isToken(v.scalar.(string)) {
		return v.errorf("not a valid header name")
	}
	return nil
}

func checkOneLine(v *value) error {
	if strings.ContainsAny(v.scalar.(string), "\r\n\x00") {
		return v.errorf("must be a single line of text")
	}
	return nil
}

func checkNotEmpty(v *value) error {
	if v.scalar == "" {
		return v.errorf("must not be empty")
	}
	return nil
}

func checkPlaceholder(v *value) error { return firstError(checkNotEmpty(v), checkOneLine(v)) }

func checkRules(v *value) error {
	return checkItems(v, document.Object, func(rule *value) error {
		return checkFields(rule, []field{
			{name: "host", typ: document.String, required: true, check: checkHost},
			{name: "methods", typ: document.List, check: checkMethods},
			{name: "paths", typ: document.List, check: checkPaths},
			{name: "require", typ: document.Boolean},
			{name: "in", typ: document.List, check: func(in *value) error {
				return checkItems(in, document.Object, checkPlace)
			}},
		})
	})
}

// checkPlace checks an entry of in: one place where the secret may be.
func checkPlace(v *value) error {
	err := checkFields(v, []field{
		{name: "header", typ: document.String, check: checkHeader},
		{name: "prefix", typ: document.String, check: checkOneLine},
		{name: "query", typ: document.String, check: checkNotEmpty},
		{name: "path", typ: document.Boolean, check: func(p *value) error {
			if p.scalar != true {
				return p.errorf("must be true; leave it out otherwise")
			}
			return nil
		}},
		{name: "basic", typ: document.Object, check: func(b *value) error {
			return checkFields(b, []field{{name: "username", typ: document.String, required: true}})
		}},
	})
	if err != nil {
		return err
	}
	places := 0
	for _, name := range []string{"header", "query", "path", "basic"} {
		if v.fields[name] != nil {
			places++
		}
	}
	if places != 1 {
		return v.errorf("needs exactly one of header, query, path and basic")
	}
	if p := v.fields["prefix"]; p != nil && v.fields["header"] == nil {
		return p.errorf("only possible together with header")
	}
	return nil
}

// field is a field of an object inside a parameter.
type field struct {
	name     string
	typ      document.Type
	required bool
	check    func(*value) error
}

func checkFields(v *value, fields []field) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(v.fields)) {
		if !slices.ContainsFunc(fields, func(f field) bool { return f.name == name }) {
			errs = append(errs, v.key(name).errorf("unknown field"))
		}
	}
	for _, f := range fields {
		c := v.fields[f.name]
		switch {
		case c != nil:
			errs = append(errs, checkKnown(c, f.typ, f.check))
		case f.required:
			errs = append(errs, v.key(f.name).errorf("required"))
		}
	}
	return errors.Join(errs...)
}

// checkEach checks a list of strings that must not be empty.
func checkEach(v *value, check func(*value) error) error {
	return checkItems(v, document.String, check)
}

func checkItems(v *value, typ document.Type, check func(*value) error) error {
	if len(v.items) == 0 {
		return v.errorf("must not be empty")
	}
	var errs []error
	for _, c := range v.items {
		errs = append(errs, checkKnown(c, typ, check))
	}
	return errors.Join(errs...)
}

// checkKnown checks type and value, unless v is open or a stand-in.
func checkKnown(v *value, typ document.Type, check func(*value) error) error {
	if !v.canCheck() {
		return nil
	}
	if err := v.checkType(typ, nil); err != nil || check == nil {
		return err
	}
	return check(v)
}

func isAlphanumeric(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9'
}

// isToken reports whether s is a token of RFC 9110: a method or header name.
func isToken(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return !isAlphanumeric(r) && !strings.ContainsRune("!#$%&'*+-.^_`|~", r)
	})
}
