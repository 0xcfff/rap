package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/0xcfff/rap"
)

// The text that show prints. Policies can come from others, so nothing that
// could control a terminal is printed as it is.

func writeChain(out *bytes.Buffer, chain []string) {
	out.WriteString(printable(strings.Join(chain, "  ->  ")) + "\n")
}

// writeOpen lists the variables to fill in, the required ones first.
func writeOpen(out *bytes.Buffer, open []rap.Variable) {
	var required, optional [][2]string
	for _, v := range open {
		text := string(v.Type)
		if v.Secret {
			text += ", secret"
		}
		if v.Required {
			required = append(required, [2]string{v.Name, text + ", required"})
			continue
		}
		def := inline(v.Default)
		if v.Secret {
			def = "<secret>"
		}
		optional = append(optional, [2]string{v.Name, text + ", default " + def})
	}
	writeSection(out, "Fill in", append(required, optional...))
}

func writeFixed(out *bytes.Buffer, fixed []rap.Parameter) {
	var rows [][2]string
	for _, p := range fixed {
		name := p.Name
		for _, line := range parameterLines(p) {
			rows = append(rows, [2]string{name, line})
			name = ""
		}
	}
	writeSection(out, "Fixed", rows)
}

func writeSection(out *bytes.Buffer, title string, rows [][2]string) {
	if len(rows) == 0 {
		return
	}
	fmt.Fprintf(out, "\n%s:\n", title)
	w := tabwriter.NewWriter(out, 10, 0, 2, ' ', 0)
	for _, row := range rows {
		fmt.Fprintf(w, "  %s\t%s\n", printable(row[0]), printable(row[1]))
	}
	w.Flush() // a bytes.Buffer does not fail
}

func parameterLines(p rap.Parameter) []string {
	if p.Secret && !p.Expression {
		return []string{"<secret>"}
	}
	list, ok := p.Value.([]any)
	if !ok {
		return []string{inline(p.Value)}
	}
	if p.Name == "rules" {
		var lines []string
		for _, rule := range list {
			lines = append(lines, ruleText(rule))
		}
		return lines
	}
	return []string{strings.TrimSuffix(strings.TrimPrefix(inline(list), "["), "]")}
}

// ruleText describes a rule of core.http.token, which was checked and has all
// its fields.
func ruleText(v any) string {
	rule, ok := v.(map[string]any)
	if !ok {
		return inline(v) // an expression
	}
	text := inline(rule["host"])
	if methods := inline(rule["methods"]); methods != "[*]" {
		text += ", methods " + methods
	} else {
		text += ", any method"
	}
	if paths := inline(rule["paths"]); paths != "[/*]" {
		text += ", paths " + paths
	} else {
		text += ", any path"
	}
	if places, ok := rule["in"].([]any); ok {
		var names []string
		for _, place := range places {
			names = append(names, placeText(place))
		}
		text += ", secret in the " + strings.Join(names, " or the ")
	} else {
		text += ", secret in " + inline(rule["in"])
	}
	switch require := rule["require"]; require {
	case true:
	case false:
		text += ", stand-in not required"
	default:
		text += ", stand-in required: " + inline(require)
	}
	return text
}

func placeText(v any) string {
	place, _ := v.(map[string]any)
	if header, ok := place["header"]; ok {
		text := "header " + inline(header)
		if prefix := place["prefix"]; prefix != "" {
			text += " after " + inline(prefix)
		}
		return text
	}
	if query, ok := place["query"]; ok {
		return "query parameter " + inline(query)
	}
	if basic, ok := place["basic"].(map[string]any); ok {
		return "password of basic authentication for user " + inline(basic["username"])
	}
	if place["path"] == true {
		return "URL path"
	}
	if path, ok := place["path"]; ok {
		return "URL path " + inline(path)
	}
	return "place " + inline(v)
}

// inline prints a value on one line: text as it is where that is clear, lists
// in brackets, objects as JSON.
func inline(v any) string {
	switch v := v.(type) {
	case string:
		if v == "" || strings.TrimSpace(v) != v || printable(v) != v {
			return strconv.Quote(v)
		}
		return v
	case []any:
		items := make([]string, len(v))
		for i, item := range v {
			items[i] = inline(item)
			if s, ok := item.(string); ok && items[i] == s && strings.Contains(s, ",") {
				items[i] = strconv.Quote(s)
			}
		}
		return "[" + strings.Join(items, ", ") + "]"
	case map[string]any:
		var b strings.Builder
		if err := encodeJSON(&b, v); err != nil {
			return "an object"
		}
		return strings.TrimSpace(b.String())
	}
	return fmt.Sprint(v)
}

func encodeJSON(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	return e.Encode(v)
}

// printable replaces characters that a terminal would act on.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
	}
	return b.String()
}
