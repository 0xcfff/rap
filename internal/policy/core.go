package policy

import (
	"errors"
	"iter"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

// corePolicy is a built-in policy. To add one, add it to corePolicies, and look
// at what knows the parameters of the others: checkFills for hosts and paths,
// hostVars and target in target.go for where secrets go, requests in warnings.go,
// and rules.go of internal/cli for what show prints.
type corePolicy struct {
	name    string
	vars    []coreVariable
	anyName bool // takes any names, all secret, and cannot be extended
}

type coreVariable struct {
	name   string
	typ    document.Type
	secret bool
	def    any // nil if required
	// check looks at a value of the right type that is known.
	check func(*value) error
	// complete adds the defaults inside a value that was checked.
	complete func(*value) *value
}

const (
	defaultHeader = "Authorization"
	defaultPrefix = "Bearer "
)

var (
	methodsVar = coreVariable{name: "methods", typ: document.List, def: []any{"*"}, check: checkMethods}
	pathsVar   = coreVariable{name: "paths", typ: document.List, def: []any{"/*"}, check: checkPaths}
	// A request without the client's stand-in for the secret must be refused.
	requireVar = coreVariable{name: "require", typ: document.Boolean, def: true}
	hostsVar   = coreVariable{name: "hosts", typ: document.List, check: checkHosts}
)

var corePolicies = []*corePolicy{
	{name: "core.http.bearer", vars: []coreVariable{
		{name: "token", typ: document.String, secret: true},
		hostsVar,
		{name: "header", typ: document.String, def: defaultHeader, check: checkHeader},
		{name: "prefix", typ: document.String, def: defaultPrefix, check: checkOneLine},
		methodsVar, pathsVar, requireVar,
	}},
	{name: "core.http.basic", vars: []coreVariable{
		{name: "username", typ: document.String, check: checkUsername},
		{name: "password", typ: document.String, secret: true},
		hostsVar, methodsVar, pathsVar, requireVar,
	}},
	{name: "core.http.token", vars: []coreVariable{
		{name: "token", typ: document.String, secret: true},
		{name: "rules", typ: document.List, check: checkRules, complete: completeRules},
	}},
	postgresPolicy,
	{name: RenderSecrets, anyName: true},
}

// IsCore reports whether ref names a built-in policy, which may not exist.
func IsCore(ref string) bool { return ref == "core" || strings.HasPrefix(ref, "core.") }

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
			def, _ := newValue(at.key(v.name), v.def, nil) // fails only when it parses
			def.builtin = true
			open.fallback = def
		}
		l.vars[v.name] = open
		l.params[v.name] = &value{origin: at.key(v.name), kind: reference, name: v.name, secret: v.secret}
	}
	return l
}

// check looks at all parameters, as far as they are known.
func (c *corePolicy) check(params map[string]*value) error {
	if err := checkFills(params); err != nil {
		return err
	}
	var errs []error
	for _, v := range c.vars {
		if p := params[v.name]; v.check != nil && p.canCheck() {
			errs = append(errs, v.check(p))
		}
	}
	return errors.Join(errs...)
}

// complete fills the defaults inside the parameters, so that nobody else has to
// know them.
func (c *corePolicy) complete(params map[string]*value) {
	for _, v := range c.vars {
		if p := params[v.name]; v.complete != nil && p != nil {
			params[v.name] = v.complete(p)
		}
	}
}

// completeRules fills the fields that a rule leaves out. What is still open
// stays as it is.
func completeRules(v *value) *value {
	return completeItems(v, func(rule *value) *value {
		rule = withFields(rule, map[string]any{
			methodsVar.name: methodsVar.def,
			requireVar.name: requireVar.def,
			"in":            []any{map[string]any{"header": defaultHeader, "prefix": defaultPrefix}},
		})
		rule.fields["in"] = completeItems(rule.fields["in"], func(place *value) *value {
			if place.fields["header"] == nil {
				return place
			}
			return withFields(place, map[string]any{"prefix": ""})
		})
		if exact := exactPlaces(rule); exact != nil && rule.fields[pathsVar.name] == nil {
			rule.fields[pathsVar.name] = &value{origin: rule.key(pathsVar.name), kind: array, items: exact, written: true}
		}
		return withFields(rule, map[string]any{pathsVar.name: pathsVar.def})
	})
}

// completeItems returns v with f applied to every object in the list v.
func completeItems(v *value, f func(*value) *value) *value {
	r := *v
	r.items = slices.Clone(v.items)
	for i, item := range r.items {
		if v.kind == array && item.kind == object {
			r.items[i] = f(item)
		}
	}
	return &r
}

// withFields returns the object v with defaults for the fields it lacks.
func withFields(v *value, defaults map[string]any) *value {
	r := *v
	r.fields = maps.Clone(v.fields)
	for name, def := range defaults {
		if r.fields[name] == nil {
			d, _ := newValue(v.key(name), def, nil) // fails only when it parses
			r.fields[name] = d.withWritten(true)    // a constant, not a secret
		}
	}
	return &r
}

// The checks name the field and never the value: it can come from a secret.

func checkMethods(v *value) error {
	return errors.Join(checkEach(v, checkMethod), checkStar(v))
}

func checkMethod(v *value) error {
	if s := v.scalar.(string); s != "*" && (!isToken(s) || strings.Contains(s, "*")) {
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
	if problem := pathProblem(s); problem != "" {
		return v.errorf("%s", problem)
	}
	return nil
}

// pathProblem says what is wrong with a path. It refuses everything that a server or proxy could read as another path than the one
// written here.
func pathProblem(s string) string {
	fixed := strings.TrimSuffix(s, "/*")
	switch {
	case !utf8.ValidString(s):
		return "a path must be valid UTF-8"
	case strings.Contains(fixed, "*"):
		return "* can only be the last part of a path, as in /x/*"
	case strings.ContainsAny(s, "?#"):
		return "a path must not contain ? or #"
	case strings.Contains(s, `\`):
		return "a path must not contain a backslash"
	case strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }):
		return "a path must not contain whitespace or control characters"
	case strings.Contains(s, "//"):
		return "a path must not contain an empty part (//)"
	}
	for part := range strings.SplitSeq(fixed, "/") {
		if problem := partProblem(part); problem != "" {
			return problem
		}
	}
	return ""
}

// partProblem checks what is between two slashes, also decoded.
func partProblem(part string) string {
	if _, err := url.PathUnescape(part); err != nil {
		return "a path must not contain an invalid percent-encoding: % needs two hexadecimal digits"
	}
	for text := range decodings(part) {
		// Some servers cut parameters off before they look for dots: "..;a=b".
		name, _, _ := strings.Cut(text, ";")
		switch {
		case name == "." || name == "..":
			return "a path must not contain the parts . and .., not even encoded"
		case strings.ContainsAny(text, `/\`):
			return "a path must not contain an encoded slash or backslash"
		case strings.Contains(text, "*"):
			return "a path must not contain an encoded *"
		case strings.ContainsFunc(text, unicode.IsControl):
			return "a path must not contain an encoded control character"
		case !utf8.ValidString(text):
			return "a path must be valid UTF-8, also decoded"
		}
	}
	return ""
}

var encoded = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// decodings gives a part of a path, what it means, and what that means, until
// nothing is encoded: a proxy and the server behind it may both decode. A % that
// starts nothing stays, as in "50%25off": some programs then decode the rest.
func decodings(part string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for {
			if !yield(part) {
				return
			}
			decoded := encoded.ReplaceAllStringFunc(part, func(s string) string {
				text, _ := url.PathUnescape(s) // it is always valid
				return text
			})
			if decoded == part {
				return
			}
			part = decoded
		}
	}
}

func checkHosts(v *value) error { return checkEach(v, checkHost) }

func checkHost(v *value) error {
	s := v.scalar.(string)
	ip, err := netip.ParseAddr(s)
	if err != nil {
		var withPort netip.AddrPort
		if withPort, err = netip.ParseAddrPort(s); err == nil && withPort.Port() == 0 {
			return v.errorf("not a valid host: port 0 cannot be used")
		}
		ip = withPort.Addr()
	}
	if err == nil {
		if ip.Zone() != "" { // any text, and it means something only on one machine
			return v.errorf("not a valid host: an IPv6 address must not have a zone")
		}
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
	s := v.scalar.(string)
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return v.errorf("must be a single line of printable text")
	}
	return nil
}

// checkUsername checks a user name for basic authentication.
func checkUsername(v *value) error {
	if strings.Contains(v.scalar.(string), ":") {
		return v.errorf("must not contain a colon: the password starts there")
	}
	return checkOneLine(v)
}

func checkNotEmpty(v *value) error {
	if v.scalar == "" {
		return v.errorf("must not be empty")
	}
	return nil
}

// checkLabel checks a text that must not be empty.
func checkLabel(v *value) error { return firstError(checkNotEmpty(v), checkOneLine(v)) }

func checkRules(v *value) error {
	return checkItems(v, document.Object, func(rule *value) error {
		err := checkFields(rule, []field{
			{name: "host", typ: document.String, required: true, check: checkHost},
			{name: "methods", typ: document.List, check: checkMethods},
			{name: "paths", typ: document.List, check: checkPaths},
			{name: "require", typ: document.Boolean},
			{name: "in", typ: document.List, check: func(in *value) error {
				return checkItems(in, document.Object, checkPlace)
			}},
		})
		if err != nil {
			return err
		}
		return checkPlacesInPaths(rule)
	})
}

// checkPlace checks an entry of in: one place where the secret may be.
func checkPlace(v *value) error {
	err := checkFields(v, []field{
		{name: "header", typ: document.String, check: checkHeader},
		{name: "prefix", typ: document.String, check: checkOneLine},
		{name: "query", typ: document.String, check: checkLabel},
		{name: "path", check: checkPathPlace},
		{name: "basic", typ: document.Object, check: func(b *value) error {
			return checkFields(b, []field{{name: "username", typ: document.String, required: true, check: checkUsername}})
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
	typ      document.Type // empty if check looks at the type
	required bool
	check    func(*value) error
}

func checkFields(v *value, fields []field) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(v.fields)) {
		if !slices.ContainsFunc(fields, func(f field) bool { return f.name == name }) {
			errs = append(errs, v.nameErrorf(name, "unknown field"))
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
	if typ != "" {
		if err := v.checkType(typ, nil); err != nil || check == nil {
			return err
		}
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
