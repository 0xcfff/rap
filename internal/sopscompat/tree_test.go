package sopscompat_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/document"
)

// The specs compare documents as trees that keep the order of fields. A leaf is
// nil, a bool, a string or a number.
type (
	field  struct{ name, value any }
	fields []field
	list   []any
	// number has one spelling for each value: JSON knows no difference between
	// 1 and 1.0.
	number string
)

func newNumber(v float64) number {
	if v == math.Trunc(v) && math.Abs(v) < 1<<63 {
		return number(strconv.FormatInt(int64(v), 10))
	}
	return number(strconv.FormatFloat(v, 'g', -1, 64))
}

// get returns a field of a map, or nil.
func (f fields) get(name string) any {
	for _, e := range f {
		if e.name == name {
			return e.value
		}
	}
	return nil
}

func (f fields) without(name string) fields {
	var r fields
	for _, e := range f {
		if e.name != name {
			r = append(r, e)
		}
	}
	return r
}

func parseYAML(data []byte) *yaml.Node {
	GinkgoHelper()
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Content) != 1 {
		Fail(failure("not valid YAML", data, err))
	}
	return doc.Content[0]
}

func readYAML(data []byte) fields {
	GinkgoHelper()
	f, ok := fromNode(parseYAML(data)).(fields)
	Expect(ok).To(BeTrue(), "not a map")
	return f
}

func fromNode(n *yaml.Node) any {
	GinkgoHelper()
	switch n.Kind {
	case yaml.MappingNode:
		f := fields{}
		for i := 0; i < len(n.Content); i += 2 {
			f = append(f, field{fromNode(n.Content[i]), fromNode(n.Content[i+1])})
		}
		return f
	case yaml.SequenceNode:
		l := list{}
		for _, item := range n.Content {
			l = append(l, fromNode(item))
		}
		return l
	}
	var v any
	Expect(n.Decode(&v)).To(Succeed())
	switch v := v.(type) {
	case nil, bool, string:
		return v
	case int:
		return number(strconv.Itoa(v))
	case float64:
		return newNumber(v)
	case time.Time:
		return v.Format(time.RFC3339Nano)
	}
	Fail(fmt.Sprintf("a value of type %T in a spec", v))
	return nil
}

func readJSON(data []byte) fields {
	GinkgoHelper()
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	f, ok := fromJSON(d).(fields)
	Expect(ok).To(BeTrue(), "not a map")
	return f
}

func fromJSON(d *json.Decoder) any {
	GinkgoHelper()
	t, err := d.Token()
	Expect(err).NotTo(HaveOccurred())
	switch t := t.(type) {
	case json.Delim:
		var r any
		if t == '{' {
			f := fields{}
			for d.More() {
				name := fromJSON(d)
				f = append(f, field{name, fromJSON(d)})
			}
			r = f
		} else {
			l := list{}
			for d.More() {
				l = append(l, fromJSON(d))
			}
			r = l
		}
		_, err := d.Token() // the closing bracket
		Expect(err).NotTo(HaveOccurred())
		return r
	case json.Number:
		if i, err := strconv.ParseInt(t.String(), 10, 64); err == nil {
			return number(strconv.FormatInt(i, 10))
		}
		v, err := t.Float64()
		Expect(err).NotTo(HaveOccurred())
		return newNumber(v)
	}
	return t
}

// inJSON tells whether JSON can hold a value: it has no infinity, no NaN and
// only valid UTF-8.
func inJSON(v any) bool {
	switch v := v.(type) {
	case fields:
		for _, f := range v {
			if !inJSON(f.name) || !inJSON(f.value) {
				return false
			}
		}
	case list:
		for _, item := range v {
			if !inJSON(item) {
				return false
			}
		}
	case string:
		return utf8.ValidString(v)
	case number:
		return v != "NaN" && v != "+Inf" && v != "-Inf"
	}
	return true
}

// hasInfinity tells whether there is a number that sops cannot write as JSON.
func hasInfinity(v any) bool {
	switch v := v.(type) {
	case fields:
		return slices.ContainsFunc(v, func(f field) bool { return hasInfinity(f.value) })
	case list:
		return slices.ContainsFunc(v, hasInfinity)
	case number:
		return !inJSON(v)
	}
	return false
}

// differences lists the places where two trees differ, at most ten.
func differences(want, got any) []any {
	var r []any
	compare("", want, got, &r)
	return r[:min(len(r), 10)]
}

func compare(path string, want, got any, r *[]any) {
	add := func(format string, args ...any) {
		*r = append(*r, "at "+path+": "+fmt.Sprintf(format, args...))
	}
	switch w := want.(type) {
	case fields:
		g, ok := got.(fields)
		if !ok || len(g) != len(w) {
			add("want %s, got %s", show(want), show(got))
			return
		}
		for i := range w {
			if w[i].name != g[i].name {
				add("want the field %s, got %s", show(w[i].name), show(g[i].name))
				continue
			}
			compare(fmt.Sprintf("%s.%v", path, w[i].name), w[i].value, g[i].value, r)
		}
	case list:
		g, ok := got.(list)
		if !ok || len(g) != len(w) {
			add("want %s, got %s", show(want), show(got))
			return
		}
		for i := range w {
			compare(fmt.Sprintf("%s[%d]", path, i), w[i], g[i], r)
		}
	default:
		if !isLeaf(got) || want != got {
			add("want %s, got %s", show(want), show(got))
		}
	}
}

func isLeaf(v any) bool {
	switch v.(type) {
	case fields, list:
		return false
	}
	return true
}

func show(v any) string {
	text := fmt.Sprintf("%T %#v", v, v)
	switch v := v.(type) {
	case fields:
		text = fmt.Sprintf("a map with %d fields", len(v))
	case list:
		text = fmt.Sprintf("a list with %d items", len(v))
	}
	if len(text) > 200 {
		text = text[:200] + "... (shortened)"
	}
	return text
}

var encryptedText = regexp.MustCompile(`^ENC\[AES256_GCM,data:[A-Za-z0-9+/=]+,iv:[A-Za-z0-9+/]{43}=,tag:[A-Za-z0-9+/]{22}==,type:str\]$`)

// wronglyEncrypted compares a sealed file with its plain content: exactly the
// texts in document.SecretField differ, and they are encrypted unless empty.
func wronglyEncrypted(plain fields, sealed []byte) (problems []any) {
	GinkgoHelper()
	got := readYAML(sealed)
	if len(got) == 0 || got[len(got)-1].name != document.SopsField {
		return []any{"the last field is not " + document.SopsField}
	}
	nonces := map[string]bool{}
	var walk func(path string, name, plain, sealed any)
	walk = func(path string, name, plain, sealed any) {
		text, isText := plain.(string)
		switch p := plain.(type) {
		case fields:
			s, ok := sealed.(fields)
			if !ok || len(s) != len(p) {
				problems = append(problems, "at "+path+": another number of fields")
				return
			}
			for i := range p {
				if p[i].name != s[i].name {
					problems = append(problems, "at "+path+": another name of a field")
				}
				walk(fmt.Sprintf("%s.%v", path, p[i].name), p[i].name, p[i].value, s[i].value)
			}
			return
		case list:
			s, ok := sealed.(list)
			if !ok || len(s) != len(p) {
				problems = append(problems, "at "+path+": another number of items")
				return
			}
			for i := range p {
				walk(fmt.Sprintf("%s[%d]", path, i), nil, p[i], s[i])
			}
			return
		}
		if name != document.SecretField || !isText || text == "" {
			if !isLeaf(sealed) || plain != sealed {
				problems = append(problems, "at "+path+": not readable as it was")
			}
			return
		}
		s, _ := sealed.(string)
		if !encryptedText.MatchString(s) {
			problems = append(problems, "at "+path+": not encrypted as SOPS does it: "+show(sealed))
			return
		}
		if nonces[s] {
			problems = append(problems, "at "+path+": the same encrypted text as in another place")
		}
		nonces[s] = true
	}
	walk("", nil, plain, got[:len(got)-1])
	return problems
}

// otherTypes lists the values whose YAML type differs between a plain document
// and the sealed one, which has the field sops more. The trees do not tell 1
// from 1.0, or a time and bytes from a text; nor does the output of sops always.
func otherTypes(path string, plain, sealed *yaml.Node) (problems []any) {
	if plain.ShortTag() != sealed.ShortTag() {
		return []any{"at " + path + ": want " + plain.ShortTag() + ", got " + sealed.ShortTag()}
	}
	for i, n := range plain.Content[:min(len(plain.Content), len(sealed.Content))] {
		problems = append(problems, otherTypes(fmt.Sprintf("%s[%d]", path, i), n, sealed.Content[i])...)
	}
	return problems[:min(len(problems), 10)]
}

// survives tells whether the YAML library, as sops uses it, writes a tree in a
// way that it can read again. It is a prediction that uses neither rap nor sops:
// the texts for which it is false are a bug of the library, see page.
func survives(v any) bool {
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(4) // the default of sops
	if hasMergeKey(v) || e.Encode(toNode(v)) != nil {
		return false
	}
	var doc yaml.Node
	if yaml.Unmarshal(b.Bytes(), &doc) != nil {
		return false
	}
	return len(differences(onlyTexts(v), fromNode(doc.Content[0]))) == 0
}

// toNode makes nodes as sops does. Only texts matter: everything else is null.
func toNode(v any) *yaml.Node {
	n := &yaml.Node{}
	switch v := v.(type) {
	case fields:
		n.Kind = yaml.MappingNode
		for _, f := range v {
			n.Content = append(n.Content, toNode(f.name), toNode(f.value))
		}
		return n
	case list:
		n.Kind = yaml.SequenceNode
		for _, item := range v {
			n.Content = append(n.Content, toNode(item))
		}
		return n
	case string:
		if n.Encode(v) == nil {
			return n
		} // sops too ignores the error, and writes null
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
}

// readable returns a tree in which every secret is a harmless text.
func readable(v any) any {
	switch v := v.(type) {
	case fields:
		r := fields{}
		for _, f := range v {
			if f.name == document.SecretField {
				f.value = "x"
			}
			r = append(r, field{f.name, readable(f.value)})
		}
		return r
	case list:
		r := list{}
		for _, item := range v {
			r = append(r, readable(item))
		}
		return r
	}
	return v
}

// hasNegativeZero tells whether there is a -0.0. The checksum has the sign, but
// sops writes the value as -0, which is the integer 0.
func hasNegativeZero(n *yaml.Node) bool {
	var v float64
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!float" && n.Decode(&v) == nil && v == 0 && math.Signbit(v) {
		return true
	}
	return slices.ContainsFunc(n.Content, hasNegativeZero)
}

// onlyTexts returns a tree in which everything but texts is null.
func onlyTexts(v any) any {
	switch v := v.(type) {
	case fields:
		r := fields{}
		for _, f := range v {
			r = append(r, field{f.name, onlyTexts(f.value)})
		}
		return r
	case list:
		r := list{}
		for _, item := range v {
			r = append(r, onlyTexts(item))
		}
		return r
	case string:
		return v
	}
	return nil
}

// hasMergeKey tells whether a field is called <<. sops 3.13.3 writes that as a
// merge key instead of a text; the version of the library in go.mod does not.
func hasMergeKey(v any) bool {
	switch v := v.(type) {
	case fields:
		return slices.ContainsFunc(v, func(f field) bool { return f.name == "<<" || hasMergeKey(f.value) })
	case list:
		return slices.ContainsFunc(v, hasMergeKey)
	}
	return false
}
