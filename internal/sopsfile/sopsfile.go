// Package sopsfile encrypts and decrypts the secrets of a profile as a SOPS
// file for age recipients.
//
// Only the age keys are those of the SOPS library. Its packages for the cipher,
// the checksum, YAML files and finding the data key are left out on purpose:
// they contain the clients of all cloud providers, and a file from someone else
// could make them connect to a server of its choice. format.go replaces them.
// internal/sopscompat compares it with the sops program, in both directions.
package sopsfile

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	sopsage "github.com/getsops/sops/v3/age"
	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/document"
)

// version is that of the SOPS library in go.mod. SOPS writes it to the file.
const version = "3.13.3"

// versionText matches the versions of SOPS. SOPS opens no file without one.
var versionText = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}(-[A-Za-z][0-9A-Za-z]*(\.(0|[1-9][0-9]{0,8}))?)?$`)

// CheckRecipient checks a public age key. SSH keys and age plugins are refused:
// a plugin is a program that a key from someone else would start.
func CheckRecipient(key string) error {
	var err error
	if strings.HasPrefix(key, "age1pq1") {
		_, err = age.ParseHybridRecipient(key)
	} else {
		_, err = age.ParseX25519Recipient(key) //nolint:staticcheck // the usual kind of age key; the deprecation only recommends the newer hybrid kind
	}
	if err != nil {
		// Not quoted: it may be a private key in the wrong place.
		return errors.New("not a public age key: it starts with age1; SSH keys and plugins are not supported")
	}
	return nil
}

// Encrypt encrypts every document.SecretField in a YAML document for the recipients and
// adds the field "sops". The document must be one that rap wrote.
func Encrypt(plain []byte, recipients []string) ([]byte, error) {
	doc, root, err := load(plain)
	if err != nil {
		return nil, err
	}
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == document.SopsField {
			return nil, errors.New("has a field sops already")
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if len(recipients) == 0 {
		return nil, errors.New("no recipient")
	}
	var ages []map[string]string
	for _, r := range recipients {
		if err := CheckRecipient(r); err != nil {
			return nil, err
		}
		k, err := sopsage.MasterKeyFromRecipient(r)
		if err != nil {
			return nil, err
		}
		if err := k.Encrypt(key); err != nil {
			return nil, err
		}
		ages = append(ages, map[string]string{"recipient": r, "enc": k.EncryptedKey})
	}

	mac, err := walk(root, func(text, place string) (string, string, error) {
		sealed, err := encrypt(text, key, place)
		return text, sealed, err
	})
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	mac, err = encrypt(mac, key, now) // the time is authenticated with it
	if err != nil {
		return nil, err
	}

	var name, meta yaml.Node
	name.SetString(document.SopsField)
	if err := meta.Encode(map[string]any{
		"age": ages, "encrypted_regex": document.EncryptedRegex, "lastmodified": now, "mac": mac, "version": version,
	}); err != nil {
		return nil, err
	}
	root.Content = append(root.Content, &name, &meta)
	return document.WriteYAML(doc)
}

// Decrypt returns the document without the field "sops" and with readable
// secrets. m is the content of that field in data. It fails if a value was
// changed after encryption. Errors contain nothing from the document.
func Decrypt(data []byte, m *document.Sealed, keys PrivateKeys) ([]byte, error) {
	doc, root, err := load(data)
	if err != nil {
		return nil, err
	}
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == document.SopsField {
			if v := child(root.Content[i+1], "version"); v == nil || !versionText.MatchString(v.Value) {
				return nil, errors.New("the field sops has no valid version")
			}
			root.Content = slices.Delete(root.Content, i, i+2)
			break
		}
	}
	key, err := keys.dataKey(m.Recipients)
	if err != nil {
		return nil, err
	}

	changed := errors.New("the file was changed after it was sealed: the SOPS checksum or a secret does not match")
	mac, err := walk(root, func(sealed, place string) (string, string, error) {
		text, err := decrypt(sealed, key, place)
		return text, text, err
	})
	if errors.Is(err, errAlias) || errors.Is(err, errName) || errors.Is(err, errTwice) {
		return nil, err
	}
	if err != nil {
		return nil, changed
	}
	want, err := decrypt(m.MAC, key, m.LastModified.Format(time.RFC3339))
	if err != nil || want != mac {
		return nil, changed
	}
	return document.WriteYAML(doc)
}

func load(data []byte) (doc, root *yaml.Node, err error) {
	doc = &yaml.Node{}
	d := yaml.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("not a YAML map")
	}
	if err := d.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("holds more than one YAML document")
	}
	if at := misplaced(doc.Content[0]); at != "" {
		return nil, nil, fmt.Errorf("%s of the profile: a field called %s outside the secrets of a binding is not possible, as SOPS would encrypt it too; give it another name", at, document.SecretField)
	}
	return doc, doc.Content[0], nil
}

// misplaced returns the place of a document.SecretField that is not in
// bindings[].secrets[] of a profile, or nothing. SOPS goes by the name alone and
// encrypts it, but nobody would read it as a secret. Other documents have it
// anywhere, in specs.
func misplaced(root *yaml.Node) string {
	if kind := child(root, "kind"); kind == nil || kind.Value != "ResourceAccessProfile" {
		return ""
	}
	secrets := map[*yaml.Node]bool{}
	for _, b := range items(child(root, "bindings")) {
		for _, s := range items(child(b, "secrets")) {
			secrets[s] = true
		}
	}
	var search func(n *yaml.Node, at string) string
	search = func(n *yaml.Node, at string) string {
		for i, item := range n.Content {
			place := fmt.Sprintf("%s[%d]", at, i)
			if n.Kind == yaml.MappingNode {
				if i%2 == 0 {
					continue // a name
				}
				name := n.Content[i-1].Value
				place = strings.TrimPrefix(at+"."+name, ".")
				if name == document.SecretField && !secrets[n] {
					return place
				}
			}
			if found := search(item, place); found != "" {
				return found
			}
		}
		return ""
	}
	return search(root, "")
}

// child returns the value of a field, or nil.
func child(n *yaml.Node, name string) *yaml.Node {
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			if n.Content[i].Value == name {
				return n.Content[i+1]
			}
		}
	}
	return nil
}

// items returns the items of a list, or nothing.
func items(n *yaml.Node) []*yaml.Node {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

// PrivateKeys opens a file. The zero value looks in the usual SOPS places, such
// as SOPS_AGE_KEY_FILE.
type PrivateKeys struct {
	identities sopsage.ParsedIdentities
}

// ReadPrivateKeys reads a file as age-keygen writes it. Its errors do not quote
// the content.
func ReadPrivateKeys(data []byte) (PrivateKeys, error) {
	var k PrivateKeys
	if err := k.identities.Import(string(data)); err != nil {
		return k, errors.New("not a file with private age keys: each line is empty, a # comment, or a key that starts with AGE-SECRET-KEY-")
	}
	if len(k.identities) == 0 {
		return k, errors.New("holds no private age key")
	}
	return k, nil
}

func (k PrivateKeys) dataKey(recipients []document.Recipient) ([]byte, error) {
	for _, r := range recipients {
		if err := CheckRecipient(r.Key); err != nil {
			return nil, err
		}
		key := &sopsage.MasterKey{Recipient: r.Key, EncryptedKey: r.EncryptedKey}
		k.identities.ApplyToMasterKey(key)
		if data, err := key.Decrypt(); err == nil {
			return data, nil
		}
	}
	// The causes can quote a key or a command, so they are left out.
	if len(k.identities) > 0 {
		return nil, errors.New("cannot be opened with this private key: it is sealed for others")
	}
	return nil, fmt.Errorf("no private key for it in the usual SOPS places, such as %s; give one with UnsealOptions.PrivateKeyFile or PrivateKey", sopsage.SopsAgeKeyFileEnv)
}
