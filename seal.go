package rap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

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
	// Recipients are public age keys. Required, unless Completes is given:
	// then the default is the recipients of the first profile.
	Recipients []string
	// Metadata is written to the profile, readable by everyone.
	Metadata map[string]string
	// Completes are the profile to add to and those that it completes itself,
	// in any order.
	Completes []ProfileFile
}

// Seal reads the bindings in files and folders with their secrets and returns a
// sealed profile. With Completes the bindings fill open variables of the
// partial bindings with the same ID; no private key is needed for that.
func (e *Engine) Seal(ctx context.Context, paths []string, o SealOptions) ([]byte, error) {
	bindings, err := document.LoadBindings(paths)
	if err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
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
		recipients = e.recipientsFor(c, recipients)
	}
	slices.Sort(recipients)
	recipients = slices.Compact(recipients)
	if len(recipients) == 0 {
		return nil, errors.New("no recipient to seal for")
	}

	s := sealing{engine: e, out: &document.Profile{Source: diag.Source{File: metaFlag}, Metadata: map[string]any{}}}
	for k, v := range o.Metadata {
		s.out.Metadata[k] = v
	}
	if len(c) == 0 {
		err = s.bindings(ctx, bindings)
	} else {
		s.out.Completes = c[len(c)-1].hash
		err = s.complete(ctx, c, bindings)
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

// recipientsFor returns the recipients of a profile that completes c: those
// given, or else those of the first profile. The checksum does not cover the
// latter, and only one of them could check it: someone may have put in others.
// A warning therefore names them.
func (e *Engine) recipientsFor(c chain, given []string) []string {
	var first []string
	for _, r := range c[0].profile.Sealed.Recipients {
		first = append(first, r.Key)
	}
	if len(given) == 0 {
		e.warn(fmt.Sprintf("sealing for the recipients that %s names; make sure that they are the right ones, or give the recipient yourself: %s", c[0].name, strings.Join(first, ", ")))
		return first
	}
	if !sameSet(given, first) {
		e.warn(fmt.Sprintf("%s is sealed for others: %s; only the recipients given are used", c[0].name, strings.Join(first, ", ")))
	}
	return given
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
	out    *document.Profile
	// secrets are all secret values that went into it.
	secrets []policy.Filled
}

func (s *sealing) pointers() policy.Pointers { return pointers{s.engine.registry, ReadSecrets} }

// bindings adds the bindings of a first profile.
func (s *sealing) bindings(ctx context.Context, bindings []document.Binding) error {
	var (
		resolved []*ResolvedBinding
		errs     []error
		carry    = carrier{names: map[policy.Address]string{}, taken: map[string]bool{}}
	)
	for _, b := range bindings {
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
	return errors.Join(append(errs, render.CheckNames(resolved))...)
}

func (s *sealing) addSecrets(filled []policy.Filled) {
	for _, f := range filled {
		if !f.Secret {
			continue
		}
		s.secrets = append(s.secrets, f)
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
// everyone can read, such as metadata, and warns of secrets that are empty.
func (s *sealing) checkReadable() error {
	var errs []error
	type place struct{ file, field string }
	seen := map[place]bool{}
	for _, secret := range s.secrets {
		at := place{secret.Source.File, secret.Source.Prefix + "." + secret.Field}
		if seen[at] {
			continue
		}
		if secret.Value == "" {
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
				if !seen[at] && strings.Contains(readable, text) {
					seen[at] = true
					errs = append(errs, secret.Source.Errorf(secret.Field, "the secret is also in %s of the profile, where everyone can read it", field))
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
	evaluator := c.evaluator()
	first := c[0].name
	var errs []error
	for _, b := range bindings {
		i := slices.IndexFunc(merged, func(m mergedBinding) bool { return m.binding.ID == b.ID })
		if i < 0 {
			errs = append(errs, b.Source.Errorf("id", "there is no such binding in %s", first))
			continue
		}
		m := merged[i]
		if !m.partial {
			errs = append(errs, b.Source.Errorf("id", "the binding is complete in %s; only one with resolved: false can be added to", first))
			continue
		}
		if err := s.checkPolicy(ctx, c, m, b); err != nil {
			errs = append(errs, err)
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(b.Metadata)) {
			if _, ok := m.binding.Metadata[name]; ok {
				errs = append(errs, b.Source.Errorf(diag.Join("metadata", name), "is given already in the profile"))
			}
		}
		b.Policy = m.binding.Policy
		filled, err := evaluator.Fill(ctx, b, s.pointers())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		require := policy.RequireNoDefault
		if b.Partial {
			require = policy.RequireNothing
		}
		r, err := evaluator.EvaluateFilled(ctx, b, slices.Concat(m.filled, filled), require)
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
	return errors.Join(append(errs, render.CheckNames(resolved))...)
}

// checkPolicy makes sure that a binding names the policy that its counterpart
// in the profile has, and compares the profile's copies with the policies that
// are available here.
func (s *sealing) checkPolicy(ctx context.Context, c chain, m mergedBinding, b document.Binding) error {
	same := b.Policy == m.resolvedFrom || b.Policy == m.binding.Policy
	if !same && !policy.IsCore(b.Policy) {
		own, err := s.engine.evaluator.Load(ctx, b.Policy, policy.Address{Path: b.Source.File})
		same = err == nil && own.Address.Repository != "" && own.Address.String() == m.binding.Policy
	}
	if !same {
		return b.Source.Errorf("policy", "must be that of the binding in %s: %s", c[0].name, printable(m.resolvedFrom))
	}
	return s.comparePolicies(ctx, c, m, b)
}

// comparePolicies follows the policies of a binding and their copies in the
// profile side by side. The copies are used, but they come from someone else,
// and the secrets of this party go where they say. A difference is an error. A
// copy that was not compared gives a warning, unless it is that of a local
// policy that does not exist here: nobody else can be expected to have it.
//
// Nothing is downloaded from an address that only the profile names: it would
// let the profile choose a server to connect to.
func (s *sealing) comparePolicies(ctx context.Context, c chain, m mergedBinding, b document.Binding) error {
	copies, err := c.evaluator().Chain(ctx, m.binding)
	if err != nil {
		return err
	}
	different := b.Source.Errorf("policy", "the copy of this policy in %s says something else than the policy itself", c[0].name)
	if !sameParent(b.Policy, m.binding.Policy) {
		return different
	}
	// The next policy here is ref, as written in the file from. It is empty if
	// the one before could not be loaded.
	ref, from := b.Policy, policy.Address{Path: b.Source.File}
	fromGit := false // what a policy from Git extends is from Git too, whatever the profile calls it
	for _, copied := range copies {
		address := copied.Address.String()
		fromGit = fromGit || !policy.IsLocal(address) || ref != "" && !policy.IsLocal(ref)
		var own *policy.Loaded
		reason := errors.New("the policy that extends it could not be loaded")
		if ref != "" {
			own, reason = s.engine.evaluator.Load(ctx, ref, from)
		}
		compared := own != nil
		if own == nil && s.engine.loader.IsCached(address) {
			if own, err = s.engine.evaluator.Load(ctx, address, policy.Address{}); err != nil {
				own = nil
			}
			// If ref is known, it may mean another policy than address.
			compared = own != nil && ref == ""
		}
		isMissing := ref == "" || errors.Is(reason, fs.ErrNotExist)
		if !compared && (fromGit || !isMissing) {
			s.engine.warn(b.Source.Errorf("policy", "the copy of %s in %s is used, but cannot be compared with the policy itself: %v", printable(address), c[0].name, reason).Error())
		}
		if own == nil {
			ref = ""
			continue
		}
		if !equal(own.Policy.Vars, copied.Policy.Vars) || !equal(own.Policy.Parameters, copied.Policy.Parameters) ||
			!sameParent(own.Policy.Extends, copied.Policy.Extends) {
			return different
		}
		ref, from = own.Policy.Extends, own.Address
	}
	return nil
}

// sameParent compares two references as far as their text allows: only core
// policies are always called the same.
func sameParent(a, b string) bool {
	return a == b || !policy.IsCore(a) && !policy.IsCore(b)
}

// printable quotes a text from a profile if a terminal could act on it.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}

func equal[V any](a, b map[string]V) bool {
	return len(a) == 0 && len(b) == 0 || reflect.DeepEqual(a, b)
}

// chain is a first profile and those that complete it, each the one before.
type chain []linkedProfile

type linkedProfile struct {
	name    string
	hash    string
	data    []byte
	profile *document.Profile
}

// link reads profiles and puts them in order.
func link(files []ProfileFile) (chain, error) {
	var (
		all  chain
		errs []error
	)
	for _, f := range files {
		p, err := document.ReadProfile(f.Name, f.Data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		all = append(all, linkedProfile{f.Name, fmt.Sprintf("sha256:%x", sha256.Sum256(f.Data)), f.Data, p})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	next := map[string]linkedProfile{} // by what they complete; "" for a first one
	for i, p := range all {
		completes := p.profile.Completes
		if slices.ContainsFunc(all[:i], func(o linkedProfile) bool { return o.hash == p.hash }) {
			return nil, &diag.Error{File: p.name, Reason: "is given twice"}
		}
		if completes != "" && !slices.ContainsFunc(all, func(o linkedProfile) bool { return o.hash == completes }) {
			return nil, p.profile.Source.Errorf("completes", "the profile that this one completes is missing, or was changed: no given file has the hash %s", completes)
		}
		if other, ok := next[completes]; ok {
			if completes == "" {
				return nil, &diag.Error{File: p.name, Reason: fmt.Sprintf("does not belong to %s: both are first profiles", other.name)}
			}
			return nil, p.profile.Source.Errorf("completes", "%s completes the same profile; only one can", other.name)
		}
		next[completes] = p
	}
	// Exactly one is a first profile: a file cannot contain its own hash.
	var c chain
	for p, ok := next[""]; ok; p, ok = next[p.hash] {
		c = append(c, p)
	}
	return c, nil
}

func (c chain) sealed() error {
	var errs []error
	for _, p := range c {
		if p.profile.Sealed == nil {
			errs = append(errs, &diag.Error{File: p.name, Reason: "is not sealed"})
		}
	}
	return errors.Join(errs...)
}

// checkRecipients checks the recipients of the sealed profiles. They come from
// someone else and must not be shown before.
func (c chain) checkRecipients() error {
	var errs []error
	for _, p := range c {
		if p.profile.Sealed == nil {
			continue
		}
		for i, r := range p.profile.Sealed.Recipients {
			if err := sopsfile.CheckRecipient(r.Key); err != nil {
				errs = append(errs, p.profile.Sealed.Source.Errorf(fmt.Sprintf("sops.age[%d].recipient", i), "%v", err))
			}
		}
	}
	return errors.Join(errs...)
}

// evaluator finds only the policies in the profile.
func (c chain) evaluator() *policy.Evaluator {
	l := policy.CarriedLoader{}
	for _, p := range c[0].profile.Policies {
		l[p.Address] = p.Policy
	}
	return policy.NewEvaluator(l)
}

// mergedBinding is a binding with the values of all profiles of a chain.
type mergedBinding struct {
	binding      document.Binding // without Parameters
	resolvedFrom string
	partial      bool
	filled       []policy.Filled
}

func (c chain) merge() ([]mergedBinding, error) {
	var (
		merged []mergedBinding
		errs   []error
	)
	for n, p := range c {
		for _, b := range p.profile.Bindings {
			filled := filledIn(b, p.profile.Sealed != nil)
			if n == 0 {
				merged = append(merged, mergedBinding{
					document.Binding{Source: b.Source, ID: b.ID, Policy: b.Policy, Metadata: maps.Clone(b.Metadata)},
					b.ResolvedFrom, b.Partial, filled,
				})
				continue
			}
			i := slices.IndexFunc(merged, func(m mergedBinding) bool { return m.binding.ID == b.ID })
			if i < 0 || !merged[i].partial {
				errs = append(errs, b.Source.Errorf("id", "there is no such binding with resolved: false in %s", c[0].name))
				continue
			}
			m := &merged[i]
			if b.Policy != m.binding.Policy || b.ResolvedFrom != m.resolvedFrom {
				errs = append(errs, b.Source.Errorf("policy", "is not that of the binding in %s", c[0].name))
				continue
			}
			m.filled = append(m.filled, filled...)
			for _, name := range slices.Sorted(maps.Keys(b.Metadata)) {
				if _, ok := m.binding.Metadata[name]; ok {
					errs = append(errs, b.Source.Errorf(diag.Join("metadata", name), "is given already in an earlier profile"))
					continue
				}
				if m.binding.Metadata == nil {
					m.binding.Metadata = map[string]any{}
				}
				m.binding.Metadata[name] = b.Metadata[name]
			}
		}
	}
	return merged, errors.Join(errs...)
}

// filledIn returns the values of a binding in a profile. Secrets that are still
// encrypted become stand-ins.
func filledIn(b document.ProfileBinding, sealed bool) []policy.Filled {
	var r []policy.Filled
	for _, name := range slices.Sorted(maps.Keys(b.Parameters)) {
		r = append(r, policy.Filled{Name: name, Value: b.Parameters[name], Source: b.Source, Field: diag.Join("parameters", name)})
	}
	for i, s := range b.Secrets {
		f := policy.Filled{
			Name: s.Name, Value: s.Value, Secret: true, StandIn: sealed,
			Source: b.Source, Field: fmt.Sprintf("secrets[%d].%s", i, document.SecretField),
		}
		if sealed {
			f.Value = secretText
		}
		r = append(r, f)
	}
	return r
}

// evaluate resolves the bindings. partial says what is required of those that
// are partial; the others must have every parameter, so that one that was
// removed is not replaced by a default.
func (c chain) evaluate(ctx context.Context, merged []mergedBinding, partial policy.Require) ([]*ResolvedBinding, error) {
	evaluator := c.evaluator()
	var (
		resolved []*ResolvedBinding
		errs     []error
	)
	for _, m := range merged {
		require := policy.RequireAll
		if m.partial {
			require = partial
		}
		r, err := evaluator.EvaluateFilled(ctx, m.binding, m.filled, require)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r.ResolvedFrom = m.resolvedFrom
		resolved = append(resolved, r)
	}
	if err := errors.Join(append(errs, render.CheckNames(resolved))...); err != nil {
		return nil, err
	}
	return resolved, nil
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
		for _, p := range r.Parameters {
			setValue(&b, p.Name, p.Value, p.Secret)
		}
		out.Bindings = append(out.Bindings, b)
	}
	return out.Encode()
}

// open decrypts the secrets of a sealed profile.
func (p linkedProfile) open(keys sopsfile.PrivateKeys) error {
	plain, err := sopsfile.Decrypt(p.data, p.profile.Sealed, keys)
	if err != nil {
		return &diag.Error{File: p.name, Reason: err.Error()}
	}
	opened, err := document.ReadProfile(p.name, plain)
	if err != nil {
		return err
	}
	// Only the values are taken over: the lines in opened are not those of the file.
	for i, b := range opened.Bindings {
		for j, s := range b.Secrets {
			p.profile.Bindings[i].Secrets[j].Value = s.Value
		}
	}
	p.profile.Sealed = nil
	return nil
}

// CheckProfiles checks a profile, sealed or not, together with those that
// complete it. It needs no key and does not see the secrets, so it cannot check
// them or the SOPS checksum. Of a profile that completes one that is not given
// it checks only the form.
func CheckProfiles(ctx context.Context, files []ProfileFile) error {
	if len(files) == 1 {
		p, err := document.ReadProfile(files[0].Name, files[0].Data)
		if err != nil {
			return err
		}
		if p.Completes != "" {
			return nil
		}
	}
	c, err := link(files)
	if err != nil || len(c) == 0 {
		return err
	}
	errs := []error{c.checkRecipients()}
	merged, err := c.merge()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	_, err = c.evaluate(ctx, merged, policy.RequireNothing)
	return errors.Join(append(errs, err)...)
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
		for i := range r.Parameters {
			q := &r.Parameters[i]
			if !q.Secret {
				continue
			}
			q.StandIn = true
			if s == SkipSecrets {
				q.Value = secretText
			} else {
				q.Value = fake(q.Value, fmt.Sprintf("fake-%s-%s", r.ID, q.Name))
			}
		}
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
