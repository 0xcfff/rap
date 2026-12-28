package rap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
	"github.com/0xcfff/rap/internal/render"
	"github.com/0xcfff/rap/internal/sopsfile"
)

// ProfileFile is a profile as it was read. The exact bytes matter: a profile
// names the one that it completes by its hash.
type ProfileFile struct {
	Name string // for errors
	Data []byte
}

// SealOptions are the settings of Seal.
type SealOptions struct {
	// Recipients are public age keys. Required, unless Completes is given: then
	// the recipients are those of the first profile, and others here are an error.
	Recipients []string
	// Metadata is written to the profile, readable by everyone. An *Error about it
	// has "SealOptions" as its File.
	Metadata map[string]string
	// Completes are the profile to add to and those that it completes itself,
	// in any order.
	Completes []ProfileFile
	// OnRisk is called for each place where a secret could reach somebody who
	// must not have it, and says whether to go on. If it returns false once, or is
	// nil, Seal fails with these errors and returns no profile. Each is a
	// *ReadableSecretError or an *OpenHostError; return false for a type that you
	// do not know, as others can be added.
	OnRisk func(risk error) (goOn bool)
}

// ReadableSecretError says that a secret is also in a readable field of the
// profile. It does not contain the secret. Problem is also what errors.As gives
// for an *Error.
type ReadableSecretError struct {
	Problem *Error // where the secret is from, and the reason, which names Field
	Field   string // the readable field in the profile, such as "bindings[0].metadata"
}

func (e *ReadableSecretError) Error() string { return e.Problem.Error() }

func (e *ReadableSecretError) Unwrap() error { return e.Problem }

// OpenHostError says that a binding adds a secret, and that whoever adds it cannot
// know where it goes. Either a variable that is a part of a host or port has no
// value yet, also if it has a default: whoever adds the next file can choose it.
// Or an earlier profile has a secret as its value; this is an error for a variable
// that is a part of the sslmode of PostgreSQL too. Problem is also what errors.As
// gives for an *Error.
type OpenHostError struct {
	Problem  *Error
	Binding  string   // its ID
	Variable string   // such as "region"
	Hosts    []string // as far as they are known, such as "{{ .region }}.example.com"
	HiddenIn string   // the profile that has the value as a secret; empty if there is none
}

func (e *OpenHostError) Error() string { return e.Problem.Error() }

func (e *OpenHostError) Unwrap() error { return e.Problem }

// Seal reads the secrets of the bindings and returns a sealed profile. With Completes the bindings fill open variables of the
// partial bindings with the same ID; no private key is needed for that. What is
// not open there is left out and not read; nothing to add is an error.
// Options.Warn gets what Warnings returns for all bindings of the profile, those
// of Completes included.
func (e *Engine) Seal(ctx context.Context, bindings []Binding, o SealOptions) ([]byte, error) {
	list, err := documents(bindings)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("there are no bindings to seal")
	}
	// Everything about the recipients comes first: before a secret is read, and
	// before a message shows a key.
	recipients := slices.Clone(o.Recipients)
	for _, r := range recipients {
		if err := sopsfile.CheckRecipient(r); err != nil {
			return nil, fmt.Errorf("recipient: %w", err)
		}
	}
	var c chain
	if len(o.Completes) > 0 {
		if c, err = link(o.Completes); err != nil {
			return nil, err
		}
		if err := errors.Join(c.sealed(), c.checkRecipients()); err != nil {
			return nil, err
		}
		if recipients, err = e.recipientsOf(c, recipients); err != nil {
			return nil, err
		}
	}
	slices.Sort(recipients)
	recipients = slices.Compact(recipients)
	if len(recipients) == 0 {
		return nil, errors.New("no recipient to seal for")
	}

	s := sealing{engine: e, goOn: o.OnRisk, out: &document.Profile{Source: diag.Source{File: "SealOptions"}, Metadata: map[string]any{}}}
	for k, v := range o.Metadata {
		s.out.Metadata[k] = v
	}
	if len(c) == 0 {
		err = s.bindings(ctx, list)
	} else {
		s.out.Completes = c[len(c)-1].hash
		err = s.complete(ctx, c, list)
	}
	if err != nil {
		return nil, err
	}
	if err := s.checkReadable(); err != nil {
		return nil, err
	}
	plain, err := s.out.Encode()
	if err != nil {
		return nil, err
	}
	return sopsfile.Encrypt(plain, recipients)
}

// recipientsOf returns the recipients of the first profile of c, which are those
// of every profile that completes it. The checksum does not cover them, and only
// one of them could check it: someone may have put in others. given, if there are
// any, must therefore be the same; without them a warning names those taken over.
func (e *Engine) recipientsOf(c chain, given []string) ([]string, error) {
	var first []string
	for _, r := range c[0].profile.Sealed.Recipients {
		first = append(first, r.Key)
	}
	names := strings.Join(first, ", ")
	if len(given) == 0 {
		e.warn(fmt.Sprintf("sealing for the recipients that %s names; make sure that they are the right ones: %s", c[0].name, names))
		return first, nil
	}
	if !sameSet(given, first) {
		return nil, c[0].profile.Sealed.Source.Errorf("sops.age", "is sealed for other recipients than those given: %s", names)
	}
	return first, nil
}

// sameSet compares two lists without order and repetition.
func sameSet(a, b []string) bool {
	return slices.Equal(slices.Compact(slices.Sorted(slices.Values(a))), slices.Compact(slices.Sorted(slices.Values(b))))
}

// sealing collects the content of a new profile.
type sealing struct {
	engine *Engine
	goOn   func(risk error) bool // can be nil
	out    *document.Profile
	// secrets are all secret values that went into it.
	secrets []policy.Filled
}

// accepts asks the caller about a risk.
func (s *sealing) accepts(risk error) bool { return s.goOn != nil && s.goOn(risk) }

func (s *sealing) pointers() policy.Pointers { return s.engine.pointers(ReadSecrets) }

// bindings adds the bindings of a first profile.
func (s *sealing) bindings(ctx context.Context, bindings []document.Binding) error {
	var (
		resolved []*ResolvedBinding
		errs     []error
		carry    = carrier{names: map[policy.Address]string{}, taken: map[string]bool{}}
		checked  []*ResolvedBinding // for warnings, which show no value that was read
	)
	for _, b := range bindings {
		s.engine.warnOfSchemes(b)
		// First without the secrets, so that none is read if something is wrong.
		unread, err := s.engine.evaluator.Evaluate(ctx, b, s.engine.pointers(SkipSecrets))
		if err == nil && b.Partial {
			err = s.checkOpenHosts(ctx, b)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r, err := s.engine.evaluator.Evaluate(ctx, b, s.pointers())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		resolved = append(resolved, r)
		filled, err := s.engine.evaluator.Fill(ctx, b, s.pointers())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.addSecrets(filled)
		checked = append(checked, unread)
		out := document.ProfileBinding{
			Source: b.Source, ID: b.ID, ResolvedFrom: b.Policy, Policy: r.Policy, Partial: b.Partial, Metadata: b.Metadata,
		}
		if b.Partial {
			policies, err := s.engine.evaluator.Chain(ctx, b)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if len(policies) > 0 {
				out.Policy = carry.add(policies)
			}
			setFilled(&out, filled)
		} else {
			setPolicy(&out, r)
			for _, p := range r.Parameters {
				setValue(&out, p.Name, p.Value, p.Secret)
				if p.Secret { // can differ from the variables that feed it
					s.addSecrets([]policy.Filled{{
						Name: p.Name, Value: p.Value, Secret: true, Source: b.Source, Field: diag.Join("parameters", p.Name),
					}})
				}
			}
		}
		s.out.Bindings = append(s.out.Bindings, out)
	}
	s.out.Policies = carry.policies
	return s.finish(errs, resolved, checked)
}

// checkOpenHosts is openHosts for a binding of a first profile.
func (s *sealing) checkOpenHosts(ctx context.Context, b document.Binding) error {
	filled, err := s.engine.evaluator.Fill(ctx, b, s.engine.pointers(SkipSecrets))
	if err != nil || !hasSecret(filled) {
		return err
	}
	result, err := s.engine.evaluator.Outline(ctx, b, filled)
	if err != nil {
		return err
	}
	return s.openHosts(b, b, nil, filled, result)
}

// openHosts makes sure that every host for the secrets that b adds is final and
// known to whoever adds them, unless the caller accepts it. given is b as the
// caller made it, earlier has the values of the profiles before and filled those
// of b too. result is what they give. A variable with a default is open too: a
// later profile can still fill it.
func (s *sealing) openHosts(b, given document.Binding, earlier, filled []policy.Filled, result *policy.Outline) error {
	var errs []error
	ask := func(name, hiddenIn, format string, args ...any) {
		risk := &OpenHostError{Binding: b.ID, Variable: name, Hosts: result.Given.Hosts, HiddenIn: hiddenIn}
		errors.As(given.Source.Errorf(diag.Join("parameters", name), format, args...), &risk.Problem)
		if !s.accepts(risk) {
			errs = append(errs, risk)
		}
	}
	find := func(in []policy.Filled, name string) *policy.Filled {
		if i := slices.IndexFunc(in, func(f policy.Filled) bool { return f.Name == name }); i >= 0 {
			return &in[i]
		}
		return nil
	}
	hidden := func(name, decides string) bool {
		f := find(earlier, name)
		if f == nil || !f.Secret {
			return false
		}
		yours := ""
		if _, ok := given.Parameters[name]; ok {
			yours = "; your value for it is not used"
		}
		ask(name, f.Source.File, "is a secret in %s, so nobody but the recipient can check %s%s", f.Source.File, decides, yours)
		return true
	}
	s.warnOfHiddenUse(given, earlier, result)
	hosts := hostList(result.Given.Hosts)
	for _, name := range slices.Sorted(maps.Keys(result.HostVars)) {
		if !hidden(name, fmt.Sprintf("where the secrets of binding %q go: to %s", b.ID, hosts)) && find(filled, name) == nil {
			ask(name, "", "is still open, so whoever adds the next file can choose where the secrets of binding %q go: now to %s; give it a value", b.ID, hosts)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(result.SSLModeVars)) {
		if !hidden(name, fmt.Sprintf("how the server that gets the secrets of binding %q is checked", b.ID)) && find(filled, name) == nil {
			s.engine.warn(given.Source.Errorf(diag.Join("parameters", name),
				"is still open, so whoever adds the next file can choose how the server that gets the secrets of this binding is checked; give it a value").Error())
		}
	}
	return errors.Join(errs...)
}

// warnOfHiddenUse warns if an earlier profile has as a secret what a path, a query
// name or a database is made of. The host is known then, or openHosts says that it
// is not, but not what the secrets that given adds can be used for there.
func (s *sealing) warnOfHiddenUse(given document.Binding, earlier []policy.Filled, result *policy.Outline) {
	var fields, files []string
	for _, field := range slices.Sorted(maps.Keys(result.UseVars)) {
		for _, f := range earlier {
			if !f.Secret || !result.UseVars[field][f.Name] {
				continue
			}
			if !slices.Contains(fields, field) {
				fields = append(fields, field)
			}
			if !slices.Contains(files, f.Source.File) {
				files = append(files, f.Source.File)
			}
		}
	}
	if len(fields) > 0 {
		s.engine.warn(given.Source.Errorf("policy", "secrets of %s decide about %s for the secrets that this binding adds, so nobody but the recipient can check them",
			strings.Join(files, ", "), strings.Join(fields, ", ")).Error())
	}
}

func hasSecret(filled []policy.Filled) bool {
	return slices.ContainsFunc(filled, func(f policy.Filled) bool { return f.Secret })
}

// finish checks all bindings of the profile together. checked are the same as
// resolved, without what was read.
func (s *sealing) finish(errs []error, resolved, checked []*ResolvedBinding) error {
	if err := errors.Join(append(errs, render.CheckNames(resolved))...); err != nil {
		return err
	}
	for _, w := range Warnings(checked) {
		s.engine.warn(w.Error())
	}
	return nil
}

func (s *sealing) addSecrets(filled []policy.Filled) {
	for _, f := range filled {
		if !f.Secret {
			continue
		}
		s.secrets = append(s.secrets, f)
	}
}

// setPolicy notes which policy was named in a binding that keeps only its core
// policy. A core policy has only its name.
func setPolicy(b *document.ProfileBinding, r *ResolvedBinding) {
	if r.PolicyID != r.Policy {
		b.PolicyID, b.PolicyTitle = r.PolicyID, r.PolicyTitle
	}
}

func setFilled(b *document.ProfileBinding, filled []policy.Filled) {
	for _, f := range filled {
		setValue(b, f.Name, f.Value, f.Secret)
	}
}

func setValue(b *document.ProfileBinding, name string, value any, secret bool) {
	if secret {
		b.Secrets = append(b.Secrets, document.Secret{Name: name, Value: value})
		return
	}
	if b.Parameters == nil {
		b.Parameters = map[string]any{}
	}
	b.Parameters[name] = value
}

// minSearched is the length from which a secret is searched in the readable
// part, without white space around it. A shorter one would be found in unrelated text.
const minSearched = 8

// checkReadable makes sure that no secret is in the part of the profile that
// everyone can read, such as metadata, unless the caller accepts it. It warns of
// secrets that are empty.
//
// A number is compared by its value and by how both files have it. The names in a
// map that is a secret are not looked for, although they are encrypted: they say
// what a secret is, such as "password", and the readable part has the same words.
func (s *sealing) checkReadable() error {
	type readable struct {
		field   string
		texts   []string
		numbers []document.Decimal
	}
	var all []readable
	s.out.Readable(func(field string, value any, written string) {
		all = append(all, readable{field, append(document.ScalarTexts(value), written), document.ScalarDecimals(value)})
	})
	var errs []error
	type place struct{ file, field, readable string }
	seen := map[place]bool{}
	for _, secret := range s.secrets {
		at := place{file: secret.Source.File, field: secret.Source.Prefix + "." + secret.Field}
		if secret.Value == "" && !seen[at] {
			seen[at] = true
			s.engine.warn(secret.Source.Errorf(secret.Field, "the secret is empty, which everyone can see in the profile").Error())
		}
		texts, numbers := searched(secret)
		for _, r := range all {
			at.readable = r.field
			if seen[at] || !slices.ContainsFunc(texts, func(secret string) bool {
				return slices.ContainsFunc(r.texts, func(text string) bool { return strings.Contains(text, secret) })
			}) && !slices.ContainsFunc(numbers, func(n document.Decimal) bool { return slices.Contains(r.numbers, n) }) {
				continue
			}
			seen[at] = true
			err := &ReadableSecretError{Field: r.field}
			errors.As(secret.Source.Errorf(secret.Field, "the secret is also in %s of the profile, where everyone can read it", r.field), &err.Problem)
			if !s.accepts(err) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// searched returns the texts and numbers that must not be readable, without those
// that are too short.
func searched(secret policy.Filled) (texts []string, numbers []document.Decimal) {
	add := func(text string) {
		// A line break at the end is easily lost on the way into another field.
		if text = strings.TrimSpace(text); len(text) >= minSearched {
			texts = append(texts, text)
		}
	}
	var walk func(field string, v any)
	walk = func(field string, v any) {
		switch v := v.(type) {
		case []any:
			for i, item := range v {
				walk(fmt.Sprintf("%s[%d]", field, i), item)
			}
		case map[string]any:
			for name, item := range v {
				walk(diag.Join(field, name), item)
			}
		case nil, bool:
		default:
			for _, text := range document.ScalarTexts(v) {
				add(text)
			}
			add(secret.Source.WrittenAt(field))
			for _, n := range document.ScalarDecimals(v) {
				if n.Len() < minSearched {
					continue
				}
				numbers = append(numbers, n)
				for _, text := range n.Texts() {
					add(text)
				}
			}
		}
	}
	walk(secret.Field, secret.Value)
	add(secret.Read)
	return texts, numbers
}

// carrier collects the policies that go into a profile and gives them
// addresses. A policy from Git keeps its repository, path and commit. A local
// one has no address that means something elsewhere: it is called by its file
// name, which does not tell where it is on this machine.
type carrier struct {
	policies []document.CarriedPolicy
	names    map[policy.Address]string
	taken    map[string]bool
}

// add adds a chain, without what is there already, and returns the address of
// its first policy.
func (c *carrier) add(policies []*policy.Loaded) string {
	next := policies[len(policies)-1].Policy.Extends // a core policy
	for _, p := range slices.Backward(policies) {
		name, known := c.names[p.Address]
		if !known {
			name = c.name(p.Address)
			c.names[p.Address], c.taken[name] = name, true
			carried := *p.Policy
			carried.Extends = next
			c.policies = append(c.policies, document.CarriedPolicy{Address: name, Policy: &carried})
		}
		next = name
	}
	return next
}

func (c *carrier) name(a policy.Address) string {
	if a.Repository != "" {
		return a.String()
	}
	base := filepath.Base(a.Path)
	ext := filepath.Ext(base)
	name := "./" + base
	for i := 2; c.taken[name]; i++ {
		name = fmt.Sprintf("./%s-%d%s", strings.TrimSuffix(base, ext), i, ext)
	}
	return name
}

// UnsealOptions are the settings of Unseal.
type UnsealOptions struct {
	// PrivateKeyFile holds the recipient's age keys, as age-keygen writes them.
	PrivateKeyFile string
	// PrivateKey is the content of such a file, made with Secret, for a program that
	// has the keys in memory. It excludes PrivateKeyFile. Without both the usual SOPS
	// places are used, such as SOPS_AGE_KEY_FILE.
	PrivateKey SecretValue
}

// keys reads the private keys. No error quotes them.
func (o UnsealOptions) keys() (sopsfile.PrivateKeys, error) {
	var none sopsfile.PrivateKeys // looks in the usual places
	src, field := diag.Source{File: "UnsealOptions"}, "PrivateKey"
	var data []byte
	switch {
	case !o.PrivateKey.IsZero() && o.PrivateKeyFile != "":
		return none, src.Errorf(field, "is not possible together with PrivateKeyFile")
	case !o.PrivateKey.IsZero():
		v, err := o.PrivateKey.Reveal()
		if err != nil {
			return none, src.Errorf(field, "%v", err)
		}
		text, ok := v.(string)
		if !ok {
			return none, src.Errorf(field, "must be a string")
		}
		data = []byte(text)
	case o.PrivateKeyFile != "":
		var err error
		if data, err = os.ReadFile(o.PrivateKeyFile); err != nil {
			return none, diag.FileError(o.PrivateKeyFile, err)
		}
		src, field = diag.Source{File: o.PrivateKeyFile}, ""
	default:
		return none, nil
	}
	k, err := sopsfile.ReadPrivateKeys(data)
	if err != nil {
		return none, src.Errorf(field, "%v", err)
	}
	return k, nil
}

// Unseal decrypts a profile together with those that complete it, given in any
// order, and returns one complete profile with readable secrets. It needs no
// Engine: nothing in a profile makes it read a policy, a pointer or a setting.
func Unseal(ctx context.Context, files []ProfileFile, o UnsealOptions) ([]byte, error) {
	c, err := link(files)
	if err != nil {
		return nil, err
	}
	if len(c) == 0 {
		return nil, errors.New("no profile to unseal")
	}
	if err := c.sealed(); err != nil {
		return nil, err
	}
	keys, err := o.keys()
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, p := range c {
		if err := p.open(keys); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	merged, err := c.merge()
	if err != nil {
		return nil, err
	}
	resolved, err := c.evaluate(ctx, merged, policy.RequireNoDefault)
	if err != nil {
		return nil, err
	}

	out := &document.Profile{Metadata: map[string]any{}}
	for _, p := range slices.Backward(c) { // the first one wins
		maps.Copy(out.Metadata, p.profile.Metadata)
	}
	for _, r := range resolved {
		b := document.ProfileBinding{Source: r.Source, ID: r.ID, ResolvedFrom: r.ResolvedFrom, Policy: r.Policy, Metadata: r.Metadata}
		setPolicy(&b, r)
		for _, p := range r.Parameters {
			setValue(&b, p.Name, p.Value, p.Secret)
		}
		out.Bindings = append(out.Bindings, b)
	}
	return out.Encode()
}

// CheckProfiles checks a profile, sealed or not, together with those that
// complete it. It needs no key and does not see the secrets, so it cannot check
// them or the SOPS checksum. Of a profile that completes one that is not given
// it checks only the form. The warnings are those of Warnings.
func CheckProfiles(ctx context.Context, files []ProfileFile) (warnings []error, err error) {
	if len(files) == 1 {
		p, err := document.ReadProfile(files[0].Name, files[0].Data)
		if err != nil {
			return nil, err
		}
		if p.Completes != "" {
			return nil, nil
		}
	}
	c, err := link(files)
	if err != nil || len(c) == 0 {
		return nil, err
	}
	errs := []error{c.checkRecipients()}
	merged, err := c.merge()
	if err != nil {
		return nil, errors.Join(append(errs, err)...)
	}
	resolved, err := c.evaluate(ctx, merged, policy.RequireNothing)
	if err := errors.Join(append(errs, err)...); err != nil {
		return nil, err
	}
	return Warnings(resolved), nil
}

// ResolveProfile returns the bindings of a complete profile with readable
// secrets, as Unseal makes it. All values in it are literals. Like Resolve it
// hides or replaces the secrets unless s is ReadSecrets.
func ResolveProfile(ctx context.Context, file ProfileFile, s Secrets) ([]*ResolvedBinding, error) {
	p, err := document.ReadProfile(file.Name, file.Data)
	if err != nil {
		return nil, err
	}
	switch {
	case p.Sealed != nil:
		return nil, &diag.Error{File: file.Name, Reason: "is sealed; open it with rap unseal first"}
	case p.Completes != "" || slices.ContainsFunc(p.Bindings, func(b document.ProfileBinding) bool { return b.Partial }):
		return nil, &diag.Error{File: file.Name, Reason: "is partial; give rap unseal all profiles that belong together first"}
	}
	c := chain{{name: file.Name, data: file.Data, profile: p}}
	merged, err := c.merge()
	if err != nil {
		return nil, err
	}
	resolved, err := c.evaluate(ctx, merged, policy.RequireAll)
	if err != nil || s == ReadSecrets {
		return resolved, err
	}
	for _, r := range resolved {
		hide(r, s)
	}
	return resolved, nil
}

// ReadRecipients reads public age keys from a file, one on each line. Empty
// lines and lines that start with # are left out, as in age.
func ReadRecipients(file string) ([]string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, diag.FileError(file, err)
	}
	var recipients []string
	line := 0
	for text := range bytes.Lines(data) {
		line++
		r := strings.TrimSpace(string(text))
		if r == "" || strings.HasPrefix(r, "#") {
			continue
		}
		if err := sopsfile.CheckRecipient(r); err != nil {
			return nil, &diag.Error{File: file, Line: line, Reason: err.Error()}
		}
		recipients = append(recipients, r)
	}
	if len(recipients) == 0 {
		return nil, &diag.Error{File: file, Reason: "holds no public age key"}
	}
	return recipients, nil
}
