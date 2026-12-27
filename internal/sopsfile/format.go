package sopsfile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/document"
)

// This file is the part of the SOPS format that profiles use: AES-256-GCM for
// single texts, and the checksum over all values. The SOPS packages for it
// would bring the clients of all cloud providers with them.

const (
	nonceSize = 32 // SOPS does not use the usual 12
	tagSize   = 16
)

var (
	errAlias = errors.New("YAML aliases are not possible in a sealed file")
	errName  = errors.New("has a field with a name that is not a text, which SOPS does not support")
	errTwice = errors.New("has a map with the same name twice, which SOPS does not support")
)

var encrypted = regexp.MustCompile(`^ENC\[AES256_GCM,data:([^,]+),iv:([^,]+),tag:([^,]+),type:str\]$`)

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(block, nonceSize)
}

// encrypt encrypts a text. The result can only be decrypted for the same place.
// SOPS leaves an empty text as it is.
func encrypt(text string, key []byte, place string) (string, error) {
	if text == "" {
		return "", nil
	}
	aead, err := gcm(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := aead.Seal(nil, nonce, []byte(text), []byte(place))
	data, tag := out[:len(out)-tagSize], out[len(out)-tagSize:]
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("ENC[AES256_GCM,data:%s,iv:%s,tag:%s,type:str]", b64(data), b64(nonce), b64(tag)), nil
}

func decrypt(sealed string, key []byte, place string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	m := encrypted.FindStringSubmatch(sealed)
	if m == nil {
		return "", errors.New("not an encrypted text")
	}
	var parts [3][]byte
	for i := range parts {
		var err error
		if parts[i], err = base64.StdEncoding.DecodeString(m[i+1]); err != nil {
			return "", err
		}
	}
	data, nonce, tag := parts[0], parts[1], parts[2]
	if len(nonce) != nonceSize || len(tag) != tagSize {
		return "", errors.New("not an encrypted text")
	}
	aead, err := gcm(key)
	if err != nil {
		return "", err
	}
	text, err := aead.Open(nil, nonce, append(data, tag...), []byte(place))
	return string(text), err
}

// walk replaces every document.SecretField below a map and returns the SOPS
// checksum: a hash of all values, secrets readable, in the order of the file.
// It covers neither the names of fields nor the borders between values. Comments
// are left out. replace gets the content of a field and its place, and returns
// the readable text and the new content.
func walk(root *yaml.Node, replace func(content, place string) (text, result string, err error)) (string, error) {
	sum := sha512.New()
	if err := walkNode(root, nil, sum, replace); err != nil {
		return "", err
	}
	return fmt.Sprintf("%X", sum.Sum(nil)), nil
}

func walkNode(n *yaml.Node, path []string, sum hash.Hash, replace func(string, string) (string, string, error)) error {
	secret := len(path) > 0 && path[len(path)-1] == document.SecretField
	switch {
	case secret:
		if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" {
			return errors.New("a secret is not a text")
		}
		text, result, err := replace(n.Value, strings.Join(path, ":")+":")
		if err != nil {
			return err
		}
		sum.Write([]byte(text))
		n.Tag, n.Style, n.Value = "!!str", 0, result
		if result == "" || result == text {
			n.Style = yaml.DoubleQuotedStyle
		}
	case n.Kind == yaml.MappingNode:
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			name := n.Content[i]
			if name.Kind != yaml.ScalarNode || name.ShortTag() != "!!str" {
				return errName
			}
			if seen[name.Value] {
				return errTwice
			}
			seen[name.Value] = true
			keepText(name)
			if err := walkNode(n.Content[i+1], append(path[:len(path):len(path)], name.Value), sum, replace); err != nil {
				return err
			}
		}
	case n.Kind == yaml.SequenceNode:
		for _, item := range n.Content { // SOPS does not count the items in the path
			if err := walkNode(item, path, sum, replace); err != nil {
				return err
			}
		}
	case n.Kind == yaml.ScalarNode:
		b, err := readable(n)
		if err != nil {
			return err
		}
		sum.Write(b)
		keepText(n)
	default:
		return errAlias
	}
	return nil
}

// keepText makes sure that a text is written as it was read. Package yaml
// changes some texts in block style, such as folded ones with indented lines.
func keepText(n *yaml.Node) {
	if n.Style&yaml.FoldedStyle != 0 || n.Style&yaml.LiteralStyle != 0 && strings.TrimSpace(n.Value) != n.Value {
		n.Style = n.Style&^(yaml.FoldedStyle|yaml.LiteralStyle) | yaml.DoubleQuotedStyle
	}
}

// readable returns a value as SOPS hashes it.
func readable(n *yaml.Node) ([]byte, error) {
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, errors.New("has a value that does not match its YAML tag")
	}
	switch v := v.(type) {
	case nil:
		return nil, nil
	case string:
		return []byte(v), nil
	case int:
		return []byte(strconv.Itoa(v)), nil
	case float64:
		return []byte(strconv.FormatFloat(v, 'f', -1, 64)), nil
	case bool:
		if v {
			return []byte("True"), nil
		}
		return []byte("False"), nil
	case time.Time:
		return v.MarshalText()
	}
	return nil, errors.New("has a value that SOPS does not support")
}
