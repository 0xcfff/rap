package document

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/diag"
)

// maxSize limits what a file may expand to, counted in bytes of text and field
// paths. Without it a small file could use aliases or nesting to fill the
// memory; an alias that contains itself would never end.
const maxSize = 16 << 20

// root is a YAML document as plain Go values, with positions.
type root struct {
	src  diag.Source
	data map[string]any
}

// parse splits a file into its YAML documents, each of them a map. Empty
// documents are left out, but one must remain. It stops at the first problem.
func parse(name string, data []byte) ([]root, error) {
	var roots []root
	size := 0
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &diag.Error{File: name, Reason: "not valid YAML" + nearLine(err)}
		}
		n := doc.Content[0]
		if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" {
			continue
		}
		written := map[string]string{}
		src := diag.Source{File: name, Lines: map[string]int{}, Written: func(path string) string { return written[path] }}
		c := converter{src: src, written: written, size: &size, isOurs: hasKey(n, "apiVersion")}
		v, err := c.value(n, "", n.Line)
		if err != nil {
			return nil, err
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil, c.src.Errorf("", "must be a map")
		}
		roots = append(roots, root{c.src, m})
	}
	if len(roots) == 0 {
		return nil, &diag.Error{File: name, Reason: "is empty"}
	}
	return roots, nil
}

var parserLine = regexp.MustCompile(`^yaml: line (\d+): `)

// nearLine takes the line out of a parser error. The rest of the message can
// quote the file, and so a secret. The line is often that of the enclosing
// block, or one off.
func nearLine(err error) string {
	if m := parserLine.FindStringSubmatch(err.Error()); m != nil {
		return ", near line " + m[1]
	}
	return ""
}

// converter turns YAML nodes into plain Go values and records their lines.
type converter struct {
	src     diag.Source
	written map[string]string // see diag.Source
	size    *int              // of the whole file so far
	isOurs  bool              // a document of rap, and not one with values
}

func hasKey(n *yaml.Node, name string) bool {
	for i := 0; n.Kind == yaml.MappingNode && i < len(n.Content); i += 2 {
		if n.Content[i].Value == name {
			return true
		}
	}
	return false
}

func (c converter) value(n *yaml.Node, path string, line int) (any, error) {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	*c.size += 1 + len(path) + len(n.Value)
	if *c.size > maxSize {
		return nil, &diag.Error{File: c.src.File, Reason: "is too large, or grows too large through YAML aliases or nesting"}
	}
	c.src.Lines[path] = line

	switch tag := n.ShortTag(); {
	case n.Kind == yaml.MappingNode && tag == "!!map":
		return c.mapping(n, path)
	case n.Kind == yaml.SequenceNode && tag == "!!seq":
		list := make([]any, 0, len(n.Content))
		for i, item := range n.Content {
			v, err := c.value(item, fmt.Sprintf("%s[%d]", path, i), item.Line)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		return list, nil
	case n.Kind == yaml.ScalarNode:
		return c.scalar(n, tag, path)
	}
	return nil, c.src.Errorf(path, "has an unsupported YAML tag")
}

func (c converter) mapping(n *yaml.Node, path string) (any, error) {
	m := make(map[string]any, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		line := key.Line
		if key.Kind == yaml.AliasNode {
			key = key.Alias
		}
		// Problems with a key do not quote it: it may be a value in the wrong
		// place. They are reported at the map, but with the line of the key.
		badKey := func(reason string) error {
			c.src.Lines[path] = line
			return c.src.Errorf(path, "%s", reason)
		}
		if key.Kind != yaml.ScalarNode {
			return nil, badKey("has a key that is not a string; put expressions in quotes")
		}
		switch key.ShortTag() {
		case "!!str", "!!timestamp":
		case "!!merge":
			return nil, badKey("merge keys (<<) are not supported")
		default:
			return nil, badKey("has a key that is not a string; put it in quotes")
		}
		// {token:abc} is the key "token:abc" without a value.
		if value.Kind == yaml.ScalarNode && value.Value == "" && value.ShortTag() == "!!null" && strings.Contains(key.Value, ":") {
			return nil, badKey("has a key without a value; a space may be missing after a colon")
		}
		field := diag.Join(path, key.Value)
		if _, ok := m[key.Value]; ok {
			c.src.Lines[field] = line
			return nil, c.src.Errorf(field, "is given twice")
		}
		v, err := c.value(value, field, line)
		if err != nil {
			return nil, err
		}
		m[key.Value] = v
	}
	return m, nil
}

// inMetadata matches the fields inside the metadata of a profile or binding.
var inMetadata = regexp.MustCompile(`^(bindings\[[0-9]+\]\.)?metadata[.\[]`)

func (c converter) scalar(n *yaml.Node, tag, path string) (any, error) {
	switch tag {
	case "!!str", "!!timestamp": // there are no dates in rap
		return n.Value, nil
	case "!!null":
		return nil, nil
	case "!!bool", "!!int", "!!float":
	default:
		return nil, c.src.Errorf(path, "has an unsupported YAML tag")
	}
	var v any
	if err := n.Decode(&v); err != nil {
		// The message quotes the value.
		return nil, c.src.Errorf(path, "does not match its YAML tag")
	}
	if _, ok := v.(bool); ok {
		return v, nil
	}
	if !isPlainDecimal(n.Value) {
		// The SOPS suite has these in metadata, where they give no access.
		if c.isOurs && inMetadata.MatchString(path) && hexOrNotFinite.MatchString(n.Value) {
			c.written[path] = n.Value
			switch f := v.(type) {
			case int:
				return v, nil
			case float64:
				if math.IsInf(f, 0) || math.IsNaN(f) {
					return v, nil
				}
			default: // int64 and uint64: does not fit an int
				return nil, c.src.Errorf(path, "is too large for a number; put text in quotes")
			}
		}
		return nil, c.src.Errorf(path, "is a number that is not in plain decimal form, so it would change; put it in quotes to keep it as text")
	}
	exact, err := ParseNumber(n.Value)
	switch {
	case err == nil:
	case integer.MatchString(n.Value):
		return nil, c.src.Errorf(path, "is too large for a number; put text in quotes")
	default:
		return nil, c.src.Errorf(path, "has too many digits for a number, so it would change; put text in quotes")
	}
	if fmt.Sprint(exact) != n.Value {
		c.written[path] = n.Value
	}
	return v, nil
}

// WriteYAML writes a document as profiles have it.
func WriteYAML(n *yaml.Node) ([]byte, error) {
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	if err := errors.Join(e.Encode(n), e.Close()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
