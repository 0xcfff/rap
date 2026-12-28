package rap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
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
	// Metadata is written to the profile, readable by everyone.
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

// OpenHostError says that a binding adds a secret while a variable that is a part
// of a host or port for it has no value yet, also if it has a default. Whoever
// adds the next file can then choose where the secret goes. Problem is also what
// errors.As gives for an *Error.
type OpenHostError struct {
	Problem  *Error
	Binding  string   // its ID
	Variable string   // such as "region"
	Hosts    []string // as far as they are known, such as "{{ .region }}.example.com"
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

	s := sealing{engine: e, goOn: o.OnRisk, out: &document.Profile{Source: diag.Source{File: metaFlag}, Metadata: map[string]any{}}}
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

// metaFlag is what errors about SealOptions.Metadata call their file.
const metaFlag = "--meta"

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
	return s.openHosts(b, filled, result)
}

// openHosts makes sure that every host for the secrets that b adds is final,
// unless the caller accepts it. filled are the values of all profiles so far, and
// result is what they give. A variable with a default is open too: a later
// profile can still fill it.
func (s *sealing) openHosts(b document.Binding, filled []policy.Filled, result *policy.Outline) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(result.HostVars)) {
		if slices.ContainsFunc(filled, func(f policy.Filled) bool { return f.Name == name }) {
			continue
		}
		risk := &OpenHostError{Binding: b.ID, Variable: name, Hosts: result.Given.Hosts}
		errors.As(b.Source.Errorf(diag.Join("parameters", name),
			"is still open, so whoever adds the next file can choose where the secrets of binding %q go: now to %s; give it a value", b.ID, hostList(result.Given.Hosts)), &risk.Problem)
		if !s.accepts(risk) {
			errs = append(errs, risk)
		}
	}
	return errors.Join(errs...)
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
func (s *sealing) checkReadable() error {
	var errs []error
	type place struct{ file, field, readable string }
	seen := map[place]bool{}
	for _, secret := range s.secrets {
		at := place{file: secret.Source.File, field: secret.Source.Prefix + "." + secret.Field}
		if secret.Value == "" && !seen[at] {
			seen[at] = true
			s.engine.warn(secret.Source.Errorf(secret.Field, "the secret is empty, which everyone can see in the profile").Error())
		}
		for _, text := range texts(secret.Value) {
			// A line break at the end is easily lost on the way into another field.
			text = strings.TrimSpace(text)
			if len(text) < minSearched {
				continue
			}
			s.out.Readable(func(field, readable string) {
				at.readable = field
				if seen[at] || !strings.Contains(readable, text) {
					return
				}
				seen[at] = true
				err := &ReadableSecretError{Field: field}
				errors.As(secret.Source.Errorf(secret.Field, "the secret is also in %s of the profile, where everyone can read it", field), &err.Problem)
				if !s.accepts(err) {
					errs = append(errs, err)
				}
			})
		}
	}
	return errors.Join(errs...)
}

// texts returns all strings and numbers inside a value.
func texts(v any) []string {
	switch v := v.(type) {
	case []any:
		var r []string
		for _, item := range v {
			r = append(r, texts(item)...)
		}
		return r
	case map[string]any:
		var r []string
		for _, item := range v {
			r = append(r, texts(item)...)
		}
		return r
	case nil, bool:
		return nil
	default:
		return []string{fmt.Sprint(v)}
	}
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

// complete adds the values that the bindings give to those of the chain.
func (s *sealing) complete(ctx context.Context, c chain, bindings []document.Binding) error {
	merged, err := c.merge()
	if err != nil {
		return err
	}
	// Problems of the chain itself come first: they are not the user's.
	resolved, err := c.evaluate(ctx, merged, policy.RequireNothing)
	if err != nil {
		return err
	}
	checked := slices.Clone(resolved)
	evaluator := c.evaluator()
	first := c[0].name
	var errs []error
	for _, b := range bindings {
		i := slices.IndexFunc(merged, func(m mergedBinding) bool { return m.binding.ID == b.ID })
		if i < 0 {
			s.engine.warn(b.Source.Errorf("id", "there is no such binding in %s: it is left out", first).Error())
			continue
		}
		m := merged[i]
		if !m.partial {
			continue
		}
		given := b
		conflicts, err := s.hostConflicts(ctx, c, m, b)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(conflicts)) {
			errs = append(errs, conflicts[name])
		}
		b = s.stillOpen(m, b, conflicts)
		if len(conflicts) > 0 {
			continue
		}
		s.engine.warnOfSchemes(b)
		adds := len(b.Parameters)+len(b.Metadata) > 0
		if adds {
			if err := s.checkPolicy(ctx, c, m, b); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		own := b
		b.Policy = m.binding.Policy
		require := policy.RequireNoDefault
		if b.Partial {
			require = policy.RequireNothing
		}
		// First without the secrets, so that none is read if something is wrong.
		fill := func(from policy.Pointers) (filled []policy.Filled, r *ResolvedBinding, err error) {
			if filled, err = evaluator.Fill(ctx, b, from); err == nil {
				r, err = evaluator.EvaluateFilled(ctx, b, slices.Concat(m.filled, filled), require)
			}
			return filled, r, err
		}
		unread, r, err := fill(s.engine.pointers(SkipSecrets))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		checked[i] = r
		if !adds {
			continue
		}
		if hasSecret(unread) {
			all := slices.Concat(m.filled, unread)
			result, err := evaluator.Outline(ctx, b, all)
			if err == nil {
				err = s.openHosts(b, all, result)
			}
			if err == nil {
				err = s.warnOfHosts(ctx, m, own, given, result)
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
		filled, r, err := fill(s.pointers())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		resolved[i] = r
		s.addSecrets(filled)
		out := document.ProfileBinding{
			Source: b.Source, ID: b.ID, ResolvedFrom: m.resolvedFrom, Policy: b.Policy, Partial: true, Metadata: b.Metadata,
		}
		setFilled(&out, filled)
		s.out.Bindings = append(s.out.Bindings, out)
	}
	if len(errs) == 0 && len(s.out.Bindings) == 0 {
		return fmt.Errorf("nothing is left to add to %s: what the bindings give is there already, or not in it", first)
	}
	return s.finish(errs, resolved, checked)
}

// stillOpen returns b without what m has already. What is left out is not read
// and not checked, so that several parties can use the same bindings. A plain
// value that differs gives a warning, unless conflicts has an error for it.
func (s *sealing) stillOpen(m mergedBinding, b document.Binding, conflicts map[string]error) document.Binding {
	b.Parameters, b.Metadata = maps.Clone(b.Parameters), maps.Clone(b.Metadata)
	leaveOut := func(from map[string]any, path, name string, final any, file string, canCompare bool) {
		mine, ok := from[name]
		if !ok {
			return
		}
		delete(from, name)
		if canCompare && !reflect.DeepEqual(mine, final) {
			s.engine.warn(b.Source.Errorf(diag.Join(path, name), "differs from the value in %s, which is final: yours is not used", file).Error())
		}
	}
	for _, f := range m.filled {
		leaveOut(b.Parameters, "parameters", f.Name, f.Value, f.Source.File, !f.Secret && conflicts[f.Name] == nil && s.isReadable(b.Parameters[f.Name]))
	}
	for _, name := range slices.Sorted(maps.Keys(m.binding.Metadata)) {
		leaveOut(b.Metadata, "metadata", name, m.binding.Metadata[name], "an earlier profile", true)
	}
	return b
}

// isReadable reports whether a value of a binding is neither a pointer nor a
// Secret, so that it can be compared and shown.
func (s *sealing) isReadable(value any) bool {
	_, isSecret := value.(SecretValue)
	return !isSecret && !s.isPointer(value)
}

func (s *sealing) isPointer(value any) bool {
	text, ok := value.(string)
	return ok && s.pointers().IsPointer(text)
}

// UnsealOptions are the settings of Unseal.
type UnsealOptions struct {
	// PrivateKeyFile holds the recipient's age keys, as age-keygen writes them.
	// Default: the usual SOPS places, such as SOPS_AGE_KEY_FILE.
	PrivateKeyFile string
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
	var keys sopsfile.PrivateKeys
	if o.PrivateKeyFile != "" {
		data, err := os.ReadFile(o.PrivateKeyFile)
		if err != nil {
			return nil, diag.FileError(o.PrivateKeyFile, err)
		}
		if keys, err = sopsfile.ReadPrivateKeys(data); err != nil {
			return nil, &diag.Error{File: o.PrivateKeyFile, Reason: err.Error()}
		}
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
