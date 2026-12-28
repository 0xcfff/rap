package document

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0xcfff/rap/internal/diag"
)

// All functions return *diag.Error values, several of them joined with
// errors.Join when a file has several problems. name is what errors call the
// file.

// The kinds of rap/v1 documents.
const (
	kindPolicy        = "ResourceAccessPolicy"
	kindRenderSecrets = "RenderSecretsPolicy"
	kindBinding       = "PolicyBinding"
	kindBindings      = "PolicyBindings"
	kindProfile       = "ResourceAccessProfile"
	kindConfig        = "Config"
)

var otherKinds = []string{kindRenderSecrets, kindBinding, kindBindings, kindProfile, kindConfig}

// ReadPolicy reads a file that holds exactly one ResourceAccessPolicy.
func ReadPolicy(name string, data []byte) (*Policy, error) {
	roots, err := parse(name, data)
	if err != nil {
		return nil, err
	}
	if len(roots) > 1 {
		return nil, severalInPolicyFile(roots)
	}
	return readOne(roots[0], kindPolicy, readPolicy)
}

func severalInPolicyFile(roots []root) error {
	return roots[1].src.Errorf("", "holds more than one document; a policy file holds exactly one policy")
}

// ReadConfig reads a settings file, which holds exactly one Config.
func ReadConfig(name string, data []byte) (*Config, error) {
	r, err := parseOne(name, data)
	if err != nil {
		return nil, err
	}
	return readOne(r, kindConfig, readConfig)
}

// ReadValues reads a values file: one plain YAML map without apiVersion.
func ReadValues(name string, data []byte) (*Values, error) {
	r, err := parseOne(name, data)
	if err != nil {
		return nil, err
	}
	return &Values{Source: r.src, Data: r.data}, nil
}

func parseOne(name string, data []byte) (root, error) {
	roots, err := parse(name, data)
	if err != nil {
		return root{}, err
	}
	if len(roots) > 1 {
		return root{}, roots[1].src.Errorf("", "holds more than one document; only one is allowed")
	}
	return roots[0], nil
}

// readOne reads a document that must be of the given kind.
func readOne[T any](r root, kind string, read func(fields) *T) (*T, error) {
	var p problems
	f := fields{src: r.src, data: r.data, problems: &p}
	if got := header(f); got != "" && got != kind {
		f.add("kind", "must be %s", kind)
	}
	if len(p) > 0 {
		return nil, p.err()
	}
	v := read(f)
	if err := p.err(); err != nil {
		return nil, err
	}
	return v, nil
}

// header checks and removes apiVersion and kind. It returns the kind, or "" if
// there is a problem.
func header(f fields) string {
	before := len(*f.problems)
	if v, ok := f.data["apiVersion"]; ok && v != APIVersion {
		f.add("apiVersion", "must be %s", APIVersion)
	} else if !ok {
		f.add("apiVersion", "is required")
	}
	kind := f.text("kind")
	delete(f.data, "apiVersion")
	delete(f.data, "kind")
	if len(*f.problems) > before {
		return ""
	}
	return kind
}

func readPolicy(f fields) *Policy {
	f.only("id", "title", "extends", "vars", "parameters")
	p := &Policy{
		Source:     f.src,
		ID:         f.policyID("id"),
		Title:      f.policyTitle("title"),
		Extends:    f.text("extends"),
		Parameters: f.object("parameters"),
	}
	vars, _ := f.sub("vars")
	for _, name := range vars.names() {
		switch {
		case name == "id":
			vars.add(name, "is reserved for the binding's ID")
		case !variableName.MatchString(name):
			vars.addName(name, "must be a name of letters, digits and underscores that does not start with a digit")
		}
		if p.Vars == nil {
			p.Vars = map[string]Var{}
		}
		if v, ok := vars.sub(name); ok {
			p.Vars[name] = readVar(v)
		}
	}
	return p
}

// policyID reads the ID of a policy, which is required.
func (f fields) policyID(name string) string {
	id := f.text(name)
	switch {
	case id == "":
	case !policyID.MatchString(id):
		f.add(name, "must be one or more parts joined by dots, each of lowercase letters, digits and hyphens, starting with a letter")
	case strings.HasPrefix(id, "core."):
		f.add(name, "must not start with core., which is reserved for the built-in policies")
	}
	return id
}

// IsPolicyID reports whether s has the form of the ID of a policy or the name of
// a core policy.
func IsPolicyID(s string) bool { return policyID.MatchString(s) }

// PolicyIDs returns the IDs of the policies in a file of somebody else, which may
// be broken: it reads no more than the IDs. A file for something else has none.
// With an error it is not known whether the file has one.
func PolicyIDs(name string, data []byte) ([]string, error) {
	roots, err := parse(name, data)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, r := range roots {
		if id, ok := r.data["id"].(string); ok && isPolicy(r) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// isPolicy reports whether a document is meant as a policy. One of rap with a
// mistake in its kind may be.
func isPolicy(r root) bool {
	kind, _ := r.data["kind"].(string)
	return kind == kindPolicy || r.data["apiVersion"] == APIVersion && !slices.Contains(otherKinds, kind)
}

var policyID = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)*$`)

// maxTitle is the length of a title in characters.
const maxTitle = 100

// policyTitle reads the title of a policy. It is optional, but not empty.
func (f fields) policyTitle(name string) string {
	v, ok := f.data[name]
	if !ok {
		return ""
	}
	title, isText := v.(string)
	switch {
	case v != nil && !isText:
		f.add(name, "must be a string")
	case strings.TrimSpace(title) == "":
		f.add(name, "must not be empty; leave it out instead")
	case strings.ContainsFunc(title, func(r rune) bool { return !unicode.IsPrint(r) }):
		f.add(name, "must be a single line of printable text")
	case utf8.RuneCountInString(title) > maxTitle:
		f.add(name, "must have at most %d characters", maxTitle)
	case strings.Contains(title, "{{"):
		f.add(name, "must not contain an expression")
	}
	return title
}

// variableName matches what a template can use as {{ .name }}.
var variableName = regexp.MustCompile(`^[\pL_][\pL\p{Nd}_]*$`)

func readVar(f fields) Var {
	f.only("type", "default", "secret")
	var v Var
	if t, ok := f.data["type"]; ok {
		name, _ := t.(string)
		switch v.Type = Type(name); v.Type {
		case String, Number, Boolean, List, Object:
		default:
			f.add("type", "must be string, number, boolean, list or object")
			v.Type = ""
		}
	}
	if s, ok := f.data["secret"]; ok {
		if v.Secret, ok = s.(bool); !ok {
			f.add("secret", "must be true or false")
		}
	}
	v.Default, v.HasDefault = f.data["default"]
	if v.Type != "" && !v.Type.accepts(v.Default) {
		f.add("default", "does not match type %s", v.Type)
	}
	return v
}

// accepts reports whether v can be a default of type t. Nil fits every type,
// and so does text with an expression, whose type is known only later.
func (t Type) accepts(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return t == String || strings.Contains(v, "{{")
	case bool:
		return t == Boolean
	case []any:
		return t == List
	case map[string]any:
		return t == Object
	default:
		return t == Number
	}
}

func readConfig(f fields) *Config {
	f.only("lookupPaths", "sources", "resolvers", "cacheDir")
	c := &Config{Source: f.src, Sources: map[string]Source{}, Resolvers: map[string]ExternalResolver{}}
	c.LookupPaths = readLookupPaths(f)
	if f.data["cacheDir"] != nil {
		c.CacheDir = f.text("cacheDir")
		if c.CacheDir != "" && !filepath.IsAbs(c.CacheDir) {
			f.add("cacheDir", "must be an absolute path; ~ and variables are not replaced")
		}
	}
	sources, _ := f.sub("sources")
	for _, prefix := range sources.names() {
		if err := CheckPrefix(prefix); err != nil {
			sources.addName(prefix, err.Error())
			continue
		}
		c.Sources[prefix] = readSource(sources, prefix)
	}
	resolvers, _ := f.sub("resolvers")
	for _, scheme := range resolvers.names() {
		if err := CheckScheme(scheme); err != nil {
			resolvers.addName(scheme, err.Error())
			continue
		}
		if r, ok := resolvers.sub(scheme); ok {
			c.Resolvers[scheme] = readResolver(r)
		}
	}
	return c
}

func readLookupPaths(f fields) []string {
	list, ok := f.data["lookupPaths"].([]any)
	if !ok && f.data["lookupPaths"] != nil {
		f.add("lookupPaths", "must be a list of folders")
	}
	var paths []string
	for i, v := range list {
		folder, _ := v.(string)
		if folder == "" {
			*f.problems = append(*f.problems, f.problem(fmt.Sprintf("lookupPaths[%d]", i), "must be the path of a folder"))
		}
		paths = append(paths, folder)
	}
	return paths
}

// readSource reads an address alone, or a map with address and version. That of
// std has only a version.
func readSource(sources fields, prefix string) Source {
	var s Source
	if prefix == Std {
		if _, ok := sources.data[prefix].(map[string]any); !ok {
			sources.add(prefix, "%v, as { version: v0.0.1 }", ErrStdAddress)
			return s
		}
		at, _ := sources.sub(prefix)
		at.only("address", "version")
		if at.data["address"] != nil {
			at.add("address", "%v", ErrStdAddress)
		}
		s.Version = at.text("version")
		return s
	}
	at, name := sources, prefix
	if _, ok := sources.data[prefix].(map[string]any); ok {
		at, _ = sources.sub(prefix)
		name = "address"
		at.only("address", "version")
		if at.data["version"] != nil {
			s.Version = at.text("version")
		}
	}
	if s.Address = at.text(name); s.Address != "" {
		if err := CheckFolderAddress(s.Address); err != nil {
			at.add(name, "%v", err)
		}
	}
	return s
}

// The names of what is built in, in settings and in code. The errors of these
// functions do not quote their argument.

var errBuiltIn = errors.New("is built in and cannot be redefined")

// Std is the prefix of the policies of this project. Its address is built in,
// but it can get a default version.
const Std = "std"

// ErrStdAddress is the reason for refusing an address for Std.
var ErrStdAddress = errors.New("is built in and cannot be changed; only a default version can be given")

// CheckPrefix says what is wrong with the prefix of a source.
func CheckPrefix(prefix string) error {
	switch {
	case prefix == "core":
		return errBuiltIn
	case !diag.IsName(prefix):
		return errors.New("must be a name of letters, digits, '_' and '-'")
	}
	return nil
}

var schemeName = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)

// CheckScheme says what is wrong with the scheme of a resolver.
func CheckScheme(scheme string) error {
	switch {
	case scheme == "env" || scheme == "file":
		return errBuiltIn
	case !schemeName.MatchString(scheme):
		return errors.New("must be the scheme alone, such as kpx: lowercase letters, digits, '+', '-' and '.', starting with a letter")
	}
	return nil
}

// CheckFolderAddress says whether s has the form repository//folder.
func CheckFolderAddress(s string) error {
	repository, folder, _ := strings.Cut(s, "//")
	if repository == "" || strings.HasSuffix(repository, ":") ||
		folder == "" || strings.Contains(folder, "//") || strings.Contains(s, "@") {
		return errors.New("must be a repository and a folder, such as github.com/acme/infra//policies, without a version")
	}
	return nil
}

func readResolver(f fields) ExternalResolver {
	f.only("command", "timeout")
	r := ExternalResolver{Command: f.text("command")}
	if t, ok := f.data["timeout"]; ok {
		text, _ := t.(string)
		d, err := time.ParseDuration(text)
		if err != nil || d <= 0 {
			f.add("timeout", "must be a positive duration with a unit, such as 15s")
		}
		r.Timeout = d
	}
	return r
}
