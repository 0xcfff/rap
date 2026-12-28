package document

import (
	"cmp"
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
	// PolicyID and PolicyTitle are those of the policy that ResolvedFrom names.
	// They are empty for a core policy, and with Partial: then the carried policy
	// has them.
	PolicyID    string
	PolicyTitle string
	Partial     bool // resolved: false
	Parameters  map[string]any
	Secrets     []Secret
	Metadata    map[string]any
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
	// Also if it is empty: there is one place to look for policies.
	if _, ok := f.data["policies"]; ok && p.Completes != "" {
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
	f.only("id", "resolvedFrom", "policy", "policyId", "policyTitle", "resolved", "parameters", "secrets", "metadata")
	b := ProfileBinding{
		Source: f.src, ID: f.text("id"), ResolvedFrom: f.text("resolvedFrom"), Policy: f.text("policy"),
		Parameters: f.object("parameters"), Metadata: f.object("metadata"),
	}
	if b.ID != "" { // otherwise reported already
		if err := CheckBindingID(b.ID); err != nil {
			f.add("id", "%v", err)
		}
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
	if _, ok := f.data["policyId"]; ok {
		b.PolicyID = f.policyID("policyId")
	}
	b.PolicyTitle = f.policyTitle("policyTitle")
	for _, name := range []string{"policyId", "policyTitle"} {
		if _, ok := f.data[name]; ok && b.Partial {
			f.add(name, "is not possible together with resolved: false; the policy itself has it")
		}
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
	root := newMapping(p.Source)
	root.add("apiVersion", APIVersion)
	root.add("kind", kindProfile)
	if p.Completes != "" {
		root.add("completes", p.Completes)
	}
	root.addMap("metadata", p.Metadata)
	var bindings []*mapping
	for _, b := range p.Bindings {
		m := newMapping(b.Source)
		m.add("id", b.ID)
		m.add("resolvedFrom", b.ResolvedFrom)
		m.add("policy", b.Policy)
		if b.PolicyID != "" {
			m.add("policyId", b.PolicyID)
		}
		if b.PolicyTitle != "" {
			m.add("policyTitle", b.PolicyTitle)
		}
		if b.Partial {
			m.add("resolved", false)
		}
		m.addMap("metadata", b.Metadata)
		m.addMap("parameters", b.Parameters)
		m.addSecrets(b.Secrets)
		bindings = append(bindings, m)
	}
	root.addList("bindings", bindings)
	var policies []*mapping
	for _, c := range p.Policies {
		policies = append(policies, policyMapping(c))
	}
	root.addList("policies", policies)
	if err := errors.Join(root.errs...); err != nil {
		return nil, err
	}
	return WriteYAML(root.node)
}

// mapping is a map that is written. It collects the problems of its values,
// each with the field of src that the value is from.
type mapping struct {
	node *yaml.Node
	src  diag.Source
	errs []error
}

func newMapping(src diag.Source) *mapping {
	return &mapping{node: &yaml.Node{Kind: yaml.MappingNode}, src: src}
}

// add adds a value that comes from the field with the same name.
func (m *mapping) add(name string, v any) *yaml.Node { return m.addFrom(name, name, v) }

// addFrom adds a value that comes from field, and returns its node.
func (m *mapping) addFrom(field, name string, v any) *yaml.Node {
	key, err := node(name)
	value, valueErr := node(v)
	if err := cmp.Or(err, valueErr); err != nil {
		m.errs = append(m.errs, m.src.Errorf(field, "%v", err))
		return &yaml.Node{} // nothing is written after an error
	}
	m.node.Content = append(m.node.Content, key, value)
	return value
}

// addMap adds a map unless it is empty.
func (m *mapping) addMap(name string, v map[string]any) {
	if len(v) == 0 {
		return
	}
	inner := newMapping(m.src)
	if at := findSecretField(name, v); at != "" {
		m.errs = append(m.errs, m.src.Errorf(at, "%v", ErrSecretField))
		return
	}
	for _, k := range slices.Sorted(maps.Keys(v)) {
		inner.addFrom(diag.Join(name, k), k, v[k])
	}
	m.addNode(name, inner)
}

// ErrSecretField is the reason for refusing a SecretField in another place.
var ErrSecretField = errors.New("a field called " + SecretField + " outside the secrets of a binding is not possible, as SOPS would encrypt it too; give it another name")

// findSecretField returns the path of a SecretField inside the value at path, or
// nothing. SOPS goes by the name alone.
func findSecretField(path string, v any) string {
	switch v := v.(type) {
	case []any:
		for i, item := range v {
			if at := findSecretField(path+"["+strconv.Itoa(i)+"]", item); at != "" {
				return at
			}
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			at := diag.Join(path, k)
			if k == SecretField {
				return at
			}
			if at = findSecretField(at, v[k]); at != "" {
				return at
			}
		}
	}
	return ""
}

// addList adds a list unless it is empty.
func (m *mapping) addList(name string, items []*mapping) {
	if len(items) == 0 {
		return
	}
	list := &mapping{node: &yaml.Node{Kind: yaml.SequenceNode}}
	for _, item := range items {
		list.node.Content = append(list.node.Content, item.node)
		list.errs = append(list.errs, item.errs...)
	}
	m.addNode(name, list)
}

func (m *mapping) addNode(name string, inner *mapping) {
	*m.add(name, nil) = *inner.node
	m.errs = append(m.errs, inner.errs...)
}

func (m *mapping) addSecrets(secrets []Secret) {
	var list []*mapping
	for _, s := range secrets {
		field := diag.Join("parameters", s.Name)
		entry := newMapping(m.src)
		entry.addFrom(field, "name", s.Name)
		text, ok := s.Value.(string)
		if !ok {
			var err error
			if text, err = inlineYAML(s.Value); err != nil {
				entry.errs = append(entry.errs, m.src.Errorf(field, "%v", err))
			}
			entry.add("encoding", encodingYAML)
		}
		entry.addFrom(field, SecretField, text).Style = yaml.DoubleQuotedStyle
		list = append(list, entry)
	}
	m.addList("secrets", list)
}

// inlineYAML writes a value on one line.
func inlineYAML(v any) (string, error) {
	n, err := node(v)
	if err != nil {
		return "", err
	}
	n.Style |= yaml.FlowStyle
	data, err := WriteYAML(n)
	return strings.TrimSuffix(string(data), "\n"), err
}

func policyMapping(c CarriedPolicy) *mapping {
	m := newMapping(c.Policy.Source)
	m.add("address", c.Address)
	m.add("id", c.Policy.ID)
	if c.Policy.Title != "" {
		m.add("title", c.Policy.Title)
	}
	m.add("extends", c.Policy.Extends)
	vars := map[string]any{}
	for name, v := range c.Policy.Vars {
		fields := map[string]any{}
		if v.Type != "" {
			fields["type"] = string(v.Type)
		}
		if v.HasDefault {
			fields["default"] = v.Default
		}
		if v.Secret {
			fields["secret"] = true
		}
		vars[name] = fields
	}
	m.addMap("vars", vars)
	m.addMap("parameters", c.Policy.Parameters)
	return m
}

// node converts a plain Go value. Reading it again gives an equal value. The
// errors do not quote it.
func node(v any) (*yaml.Node, error) {
	n := &yaml.Node{}
	switch v := v.(type) {
	case []any:
		n.Kind = yaml.SequenceNode
		for _, item := range v {
			c, err := node(item)
			if err != nil {
				return nil, err
			}
			n.Content = append(n.Content, c)
		}
		return n, nil
	case map[string]any:
		n.Kind = yaml.MappingNode
		for _, k := range slices.Sorted(maps.Keys(v)) {
			key, err := node(k)
			if err != nil {
				return nil, err
			}
			value, err := node(v[k])
			if err != nil {
				return nil, err
			}
			n.Content = append(n.Content, key, value)
		}
		return n, nil
	case string:
		if !utf8.ValidString(v) {
			return nil, errors.New("the value is not valid UTF-8, which a profile cannot hold")
		}
		// Package yaml fails for some of these, such as lines that start with a tab.
		if strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) || strings.TrimSpace(v) != v {
			n.Kind, n.Tag, n.Style, n.Value = yaml.ScalarNode, "!!str", yaml.DoubleQuotedStyle, v
			return n, nil
		}
	}
	if err := n.Encode(v); err != nil { // decides about quotes
		return nil, errors.New("the value cannot be written as YAML") // the cause may quote it
	}
	// Without this 1.0 is written as 1, which is read as an int.
	if _, ok := v.(float64); ok && !strings.ContainsAny(n.Value, ".eE") {
		n.Value += ".0"
		n.Tag = "!!float"
	}
	return n, nil
}

// Readable calls f for everything that can be read in the sealed profile, with
// the field it is in. value is a string, number or boolean. written is how a file
// has it, if that is another text than the profile gets, and otherwise empty. A
// name in a map is reported at the map.
func (p *Profile) Readable(f func(field string, value any, written string)) {
	text := func(field, value string) { f(field, value, "") }
	walk(f, "metadata", diag.Source{}, "", p.Metadata)
	for i, b := range p.Bindings {
		at := "bindings[" + strconv.Itoa(i) + "]"
		text(at+".id", b.ID)
		text(at+".resolvedFrom", b.ResolvedFrom)
		text(at+".policy", b.Policy)
		text(at+".policyId", b.PolicyID)
		text(at+".policyTitle", b.PolicyTitle)
		walk(f, at+".metadata", b.Source, "metadata", b.Metadata)
		walk(f, at+".parameters", b.Source, "parameters", b.Parameters)
		for _, s := range b.Secrets {
			text(at+".secrets", s.Name)
		}
	}
	for i, c := range p.Policies {
		at := "policies[" + strconv.Itoa(i) + "]"
		text(at+".address", c.Address)
		text(at+".id", c.Policy.ID)
		text(at+".title", c.Policy.Title)
		text(at+".extends", c.Policy.Extends)
		walk(f, at+".parameters", c.Policy.Source, "parameters", c.Policy.Parameters)
		for _, name := range slices.Sorted(maps.Keys(c.Policy.Vars)) {
			text(at+".vars", name)
			walk(f, at+".vars", c.Policy.Source, diag.Join("vars", name)+".default", c.Policy.Vars[name].Default)
		}
	}
}

// walk reports what is in v at the field at. path is where src has it.
func walk(f func(field string, value any, written string), at string, src diag.Source, path string, v any) {
	switch v := v.(type) {
	case []any:
		for i, item := range v {
			walk(f, at, src, path+"["+strconv.Itoa(i)+"]", item)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			f(at, k, "")
			walk(f, at, src, diag.Join(path, k), v[k])
		}
	case nil:
	default:
		f(at, v, src.WrittenAt(path))
	}
}
