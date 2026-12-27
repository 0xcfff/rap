package document

import (
	"bytes"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/diag"
)

const (
	// SopsField is the top-level field that SOPS adds to a file.
	SopsField = "sops"
	// SecretField is the only field of a profile whose value is encrypted.
	SecretField = "secretValue"
	// EncryptedRegex tells SOPS so.
	EncryptedRegex = "^" + SecretField + "$"
)

// Profile is a document of kind ResourceAccessProfile. All its values are
// literals: nothing in it is a pointer.
type Profile struct {
	Source diag.Source
	// Completes is "sha256:" and the hash of the file that this one adds to.
	Completes string
	Metadata  map[string]any
	Bindings  []ProfileBinding
	// Policies are those that the partial bindings need.
	Policies []CarriedPolicy
	// Sealed is nil if the secrets are readable.
	Sealed *Sealed
}

// Sealed is the content of the field "sops", as far as it is used. The rest says
// how SOPS would treat the file; other settings than ours are refused.
type Sealed struct {
	Source       diag.Source
	Recipients   []Recipient
	LastModified time.Time
	MAC          string
}

// Recipient is an age public key with the data key encrypted for it.
type Recipient struct {
	Key          string
	EncryptedKey string
}

// ProfileBinding is a binding in a profile. Without Partial, Policy is a core
// policy and the values are its parameters. With it, Policy is a core policy or
// the address of a carried one, and the values are those of its variables that
// were filled so far.
type ProfileBinding struct {
	Source       diag.Source
	ID           string
	ResolvedFrom string // the reference in the binding it was made from
	Policy       string
	Partial      bool // resolved: false
	Parameters   map[string]any
	Secrets      []Secret
	Metadata     map[string]any
}

// Secret is an entry of secrets.
type Secret struct {
	Name  string
	Value any // nil if the profile is sealed
}

// CarriedPolicy is a policy inside a profile. Its Extends is a core policy or
// the address of another carried policy.
type CarriedPolicy struct {
	Address string
	Policy  *Policy
}

// encodingYAML marks a secret that is not a string. It is written as YAML
// inside a string: SOPS would leave the names, the types and everything empty
// inside a list or map readable, and out of its checksum.
const encodingYAML = "yaml"

var (
	// encryptedText matches a string encrypted by SOPS. Its type is not part of
	// any checksum, and with another one SOPS returns something else than text,
	// or panics.
	encryptedText = regexp.MustCompile(`^ENC\[AES256_GCM,data:[A-Za-z0-9+/=]+,iv:[A-Za-z0-9+/=]+,tag:[A-Za-z0-9+/=]+,type:str\]$`)
	fileHash      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// carriedAddress matches an exact address in Git, and the name of a local
	// policy, which has no address that means something elsewhere.
	carriedAddress = regexp.MustCompile(`^([^@]+//[^@]+@([0-9a-f]{40}|[0-9a-f]{64})|\./[^/]+)$`)
)

// ReadProfile reads a file that holds exactly one ResourceAccessProfile, sealed
// or not. It decrypts nothing.
func ReadProfile(name string, data []byte) (*Profile, error) {
	r, err := parseOne(name, data)
	if err != nil {
		return nil, err
	}
	return readOne(r, kindProfile, readProfile)
}

func readProfile(f fields) *Profile {
	f.only("completes", "metadata", "bindings", "policies", SopsField)
	p := &Profile{Source: f.src, Metadata: f.object("metadata")}
	if _, ok := f.data["completes"]; ok {
		p.Completes = f.text("completes")
		if p.Completes != "" && !fileHash.MatchString(p.Completes) {
			f.add("completes", "must be sha256: and 64 hexadecimal digits")
		}
	}
	if _, ok := f.data[SopsField]; ok {
		if s, ok := f.sub(SopsField); ok {
			p.Sealed = readSops(s)
		}
	}
	seen := map[string]bool{}
	entries := f.entries("bindings")
	if len(entries) == 0 {
		f.add("bindings", "must be a list with at least one binding")
	}
	for _, e := range entries {
		b := readProfileBinding(e, p.Sealed != nil)
		if seen[b.ID] {
			e.add("id", "is used twice")
		}
		seen[b.ID] = true
		if p.Completes != "" && !b.Partial {
			e.add("resolved", "must be false in a profile that completes another one")
		}
		p.Bindings = append(p.Bindings, b)
	}
	carried := map[string]bool{}
	for _, e := range f.entries("policies") {
		c := CarriedPolicy{Address: e.text("address")}
		if c.Address != "" && !carriedAddress.MatchString(c.Address) {
			e.add("address", "must be a full address with a commit, or ./ and a name for a local policy")
		}
		if carried[c.Address] {
			e.add("address", "is used twice")
		}
		carried[c.Address] = true
		delete(e.data, "address")
		c.Policy = readPolicy(e)
		p.Policies = append(p.Policies, c)
	}
	if p.Completes != "" && len(p.Policies) > 0 {
		f.add("policies", "is only possible in the first profile, not in one that completes another")
	}
	return p
}

// entries returns the fields of every map in an optional list.
func (f fields) entries(name string) []fields {
	list, ok := f.data[name].([]any)
	if !ok {
		if f.data[name] != nil {
			f.add(name, "must be a list")
		}
		return nil
	}
	var r []fields
	for i, item := range list {
		src := f.src
		path := diag.Join(f.path, name) + "[" + strconv.Itoa(i) + "]"
		if src.Prefix != "" {
			path = src.Prefix + "." + path
		}
		src.Prefix = path
		e := fields{src: src, problems: f.problems}
		if e.data, ok = item.(map[string]any); !ok {
			*f.problems = append(*f.problems, e.problem("", "must be a map"))
			continue
		}
		r = append(r, e)
	}
	return r
}

func readProfileBinding(f fields, sealed bool) ProfileBinding {
	f.only("id", "resolvedFrom", "policy", "resolved", "parameters", "secrets", "metadata")
	b := ProfileBinding{
		Source: f.src, ID: f.text("id"), ResolvedFrom: f.text("resolvedFrom"), Policy: f.text("policy"),
		Parameters: f.object("parameters"), Metadata: f.object("metadata"),
	}
	if b.ID != "" && !bindingID.MatchString(b.ID) {
		f.add("id", "must be lowercase letters, digits and hyphens, starting with a letter")
	}
	if v, ok := f.data["resolved"]; ok {
		resolved, isBool := v.(bool)
		if !isBool {
			f.add("resolved", "must be true or false")
		}
		b.Partial = isBool && !resolved
	}
	if b.Policy != "" && !b.Partial && !strings.HasPrefix(b.Policy, "core.") {
		f.add("policy", "must be a core policy, as the binding is not marked with resolved: false")
	}
	seen := map[string]bool{}
	for _, e := range f.entries("secrets") {
		s := readSecret(e, sealed)
		if _, ok := b.Parameters[s.Name]; ok || seen[s.Name] {
			e.add("name", "has a value already")
		}
		seen[s.Name] = true
		b.Secrets = append(b.Secrets, s)
	}
	return b
}

func readSecret(f fields, sealed bool) Secret {
	f.only("name", "encoding", SecretField)
	s := Secret{Name: f.text("name")}
	encoding, encoded := f.data["encoding"]
	if encoded && encoding != encodingYAML {
		f.add("encoding", "must be %s; leave it out for text", encodingYAML)
	}
	text, ok := f.data[SecretField].(string)
	switch {
	case !ok:
		f.add(SecretField, "must be a string")
	case sealed:
		switch {
		case text == "" || encryptedText.MatchString(text):
		case strings.HasPrefix(text, "ENC["):
			f.add(SecretField, "is not an encrypted text as SOPS writes it")
		default:
			f.add(SecretField, "is not encrypted, although the profile is sealed")
		}
	case encoded:
		roots, err := parse("", []byte("v: "+text))
		if err != nil || len(roots) != 1 || len(roots[0].data) != 1 {
			f.add(SecretField, "is not valid YAML")
			break
		}
		s.Value = roots[0].data["v"]
	default:
		s.Value = text
	}
	return s
}

func readSops(f fields) *Sealed {
	m := &Sealed{Source: f.src, MAC: f.text("mac")}
	if m.MAC != "" && !encryptedText.MatchString(m.MAC) {
		f.add("mac", "is not an encrypted text as SOPS writes it")
	}
	for _, name := range f.names() {
		switch name {
		case "mac", "version":
		case "lastmodified":
		case "encrypted_regex":
		case "age":
			for _, e := range f.entries("age") {
				e.only("recipient", "enc")
				r := Recipient{Key: e.text("recipient"), EncryptedKey: e.text("enc")}
				m.Recipients = append(m.Recipients, r)
			}
		default:
			// SOPS writes fields that say nothing, such as "kms: []".
			switch v := f.data[name].(type) {
			case nil:
			case bool:
				if v {
					f.addName(name, "is a SOPS setting that profiles do not use")
				}
			case []any:
				if len(v) > 0 {
					f.addName(name, "is not supported: profiles are sealed for age keys only")
				}
			default:
				f.addName(name, "is a SOPS setting that profiles do not use")
			}
		}
	}
	if len(m.Recipients) == 0 {
		f.add("age", "must name at least one recipient")
	}
	if f.data["encrypted_regex"] != EncryptedRegex {
		f.add("encrypted_regex", "must be %s", EncryptedRegex)
	}
	if text := f.text("lastmodified"); text != "" {
		var err error
		if m.LastModified, err = time.Parse(time.RFC3339, text); err != nil {
			f.add("lastmodified", "is not a time")
		}
	}
	return m
}

// Encode writes the profile with readable secrets. Sealed is not used.
func (p *Profile) Encode() ([]byte, error) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	add(root, "apiVersion", APIVersion)
	add(root, "kind", kindProfile)
	if p.Completes != "" {
		add(root, "completes", p.Completes)
	}
	addMap(root, "metadata", p.Metadata)
	bindings := &yaml.Node{Kind: yaml.SequenceNode}
	for _, b := range p.Bindings {
		n := &yaml.Node{Kind: yaml.MappingNode}
		add(n, "id", b.ID)
		add(n, "resolvedFrom", b.ResolvedFrom)
		add(n, "policy", b.Policy)
		if b.Partial {
			add(n, "resolved", false)
		}
		addMap(n, "metadata", b.Metadata)
		addMap(n, "parameters", b.Parameters)
		if len(b.Secrets) > 0 {
			secrets := &yaml.Node{Kind: yaml.SequenceNode}
			for _, s := range b.Secrets {
				entry, err := secretNode(s)
				if err != nil {
					return nil, b.Source.Errorf(diag.Join("parameters", s.Name), "%v", err)
				}
				secrets.Content = append(secrets.Content, entry)
			}
			n.Content = append(n.Content, node("secrets"), secrets)
		}
		bindings.Content = append(bindings.Content, n)
	}
	root.Content = append(root.Content, node("bindings"), bindings)
	if len(p.Policies) > 0 {
		policies := &yaml.Node{Kind: yaml.SequenceNode}
		for _, c := range p.Policies {
			policies.Content = append(policies.Content, policyNode(c))
		}
		root.Content = append(root.Content, node("policies"), policies)
	}
	return emit(root)
}

func emit(n *yaml.Node) ([]byte, error) {
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	if err := errors.Join(e.Encode(n), e.Close()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func secretNode(s Secret) (*yaml.Node, error) {
	n := &yaml.Node{Kind: yaml.MappingNode}
	add(n, "name", s.Name)
	text, ok := s.Value.(string)
	if !validText(s.Value) {
		return nil, errors.New("the value is not valid UTF-8, which a profile cannot hold")
	}
	if !ok {
		v := node(s.Value)
		v.Style |= yaml.FlowStyle
		data, err := emit(v)
		if err != nil {
			return nil, err
		}
		add(n, "encoding", encodingYAML)
		text = strings.TrimSuffix(string(data), "\n")
	}
	value := node(text)
	value.Style = yaml.DoubleQuotedStyle
	n.Content = append(n.Content, node(SecretField), value)
	return n, nil
}

func validText(v any) bool {
	switch v := v.(type) {
	case string:
		return utf8.ValidString(v)
	case []any:
		return !slices.ContainsFunc(v, func(item any) bool { return !validText(item) })
	case map[string]any:
		for k, item := range v {
			if !utf8.ValidString(k) || !validText(item) {
				return false
			}
		}
	}
	return true
}

func policyNode(c CarriedPolicy) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode}
	add(n, "address", c.Address)
	add(n, "extends", c.Policy.Extends)
	vars := map[string]any{}
	for name, v := range c.Policy.Vars {
		m := map[string]any{}
		if v.Type != "" {
			m["type"] = string(v.Type)
		}
		if v.HasDefault {
			m["default"] = v.Default
		}
		if v.Secret {
			m["secret"] = true
		}
		vars[name] = m
	}
	addMap(n, "vars", vars)
	addMap(n, "parameters", c.Policy.Parameters)
	return n
}

func add(m *yaml.Node, name string, v any) { m.Content = append(m.Content, node(name), node(v)) }

func addMap(m *yaml.Node, name string, v map[string]any) {
	if len(v) > 0 {
		add(m, name, v)
	}
}

// node converts a plain Go value. Reading it again gives an equal value.
func node(v any) *yaml.Node {
	n := &yaml.Node{}
	switch v := v.(type) {
	case []any:
		n.Kind = yaml.SequenceNode
		for _, item := range v {
			n.Content = append(n.Content, node(item))
		}
	case map[string]any:
		n.Kind = yaml.MappingNode
		for _, k := range slices.Sorted(maps.Keys(v)) {
			n.Content = append(n.Content, node(k), node(v[k]))
		}
	case float64:
		_ = n.Encode(v)
		// Without this 1.0 is written as 1, which is read as an int.
		if !strings.ContainsAny(n.Value, ".eE") {
			n.Value += ".0"
			n.Tag = "!!float"
		}
	case string:
		_ = n.Encode(v) // decides about quotes
		if strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) || strings.TrimSpace(v) != v {
			n.Style = yaml.DoubleQuotedStyle
		}
	default:
		_ = n.Encode(v) // bool, int and nil do not fail
	}
	return n
}

// Readable calls f for everything that can be read in the sealed profile, with
// the field it is in. A name in a map is reported at the map.
func (p *Profile) Readable(f func(field, text string)) {
	walk(f, "metadata", p.Metadata)
	for i, b := range p.Bindings {
		at := "bindings[" + strconv.Itoa(i) + "]"
		f(at+".id", b.ID)
		f(at+".resolvedFrom", b.ResolvedFrom)
		f(at+".policy", b.Policy)
		walk(f, at+".metadata", b.Metadata)
		walk(f, at+".parameters", b.Parameters)
		for _, s := range b.Secrets {
			f(at+".secrets", s.Name)
		}
	}
	for i, c := range p.Policies {
		at := "policies[" + strconv.Itoa(i) + "]"
		f(at+".address", c.Address)
		f(at+".extends", c.Policy.Extends)
		walk(f, at+".parameters", c.Policy.Parameters)
		for _, name := range slices.Sorted(maps.Keys(c.Policy.Vars)) {
			f(at+".vars", name)
			walk(f, at+".vars", c.Policy.Vars[name].Default)
		}
	}
}

func walk(f func(field, text string), at string, v any) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			walk(f, at, item)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			f(at, k)
			walk(f, at, v[k])
		}
	case string:
		f(at, v)
	case nil:
	default:
		f(at, node(v).Value)
	}
}
