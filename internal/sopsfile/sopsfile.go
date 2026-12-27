// Package sopsfile encrypts and decrypts the secrets of a profile as a SOPS
// file for age recipients.
//
// Encryption, checksum and age keys are those of the SOPS library. Its packages
// for YAML files and for finding the data key are left out on purpose: they
// contain the clients of all cloud providers, and a file from someone else could
// make them connect to a server of its choice. What replaces them here is
// reading and writing the "sops" field. Specs compare it with the sops program,
// in both directions.
package sopsfile

import (
	"crypto/rand"
	"errors"
	"fmt"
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
	if errors.Is(err, errAlias) {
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
	if err := yaml.Unmarshal(data, doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("not a YAML map")
	}
	return doc, doc.Content[0], nil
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
	return nil, fmt.Errorf("no private key for it in the usual SOPS places, such as %s; give one with --private-key", sopsage.SopsAgeKeyFileEnv)
}
