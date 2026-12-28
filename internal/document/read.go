package document

import (
	"regexp"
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
	f.only("sources", "resolvers")
	c := &Config{Source: f.src, Sources: map[string]string{}, Resolvers: map[string]ExternalResolver{}}
	sources, _ := f.sub("sources")
	for _, prefix := range sources.names() {
		switch {
		case prefix == "core" || prefix == "std":
			sources.add(prefix, "is built in and cannot be redefined")
			continue
		case !diag.IsName(prefix):
			sources.addName(prefix, "")
			continue
		}
		address := sources.text(prefix)
		if address != "" && !isFolderAddress(address) {
			sources.add(prefix, "must be a repository and a folder, such as github.com/acme/infra//policies, without a version")
		}
		c.Sources[prefix] = address
	}
	resolvers, _ := f.sub("resolvers")
	for _, scheme := range resolvers.names() {
		switch {
		case scheme == "env" || scheme == "file":
			resolvers.add(scheme, "is built in and cannot be redefined")
			continue
		case !schemeName.MatchString(scheme):
			resolvers.addName(scheme, "must be the scheme alone, such as kpx: lowercase letters, digits, '+', '-' and '.', starting with a letter")
			continue
		}
		if r, ok := resolvers.sub(scheme); ok {
			c.Resolvers[scheme] = readResolver(r)
		}
	}
	return c
}

var schemeName = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)

// isFolderAddress reports whether s has the form repository//folder.
func isFolderAddress(s string) bool {
	repository, folder, _ := strings.Cut(s, "//")
	return repository != "" && !strings.HasSuffix(repository, ":") &&
		folder != "" && !strings.Contains(folder, "//") && !strings.Contains(s, "@")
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
