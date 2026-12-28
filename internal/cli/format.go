package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/0xcfff/rap"
)

// The text that show prints. Policies can come from others, so nothing that
// could control a terminal is printed as it is: every line goes through line.

const (
	inputsTitle = "Inputs                          r = required, s = secret"
	anyName     = "any name"
)

func writeDescription(out *bytes.Buffer, d *rap.Description) {
	line(out, heading(d.ID, d.Title))
	if len(d.Chain) > 1 {
		line(out, strings.Join(d.Chain, " -> "))
	}
	core := d.Chain[len(d.Chain)-1]
	if core == rap.RenderSecrets {
		out.WriteString("\n")
		if len(d.Fixed) == 0 {
			line(out, inputsTitle)
			line(out, "  "+anyName+"  [-s]")
			return
		}
		line(out, "Secrets")
		writeSecrets(out, d.Fixed)
		return
	}
	if len(d.Open) > 0 {
		out.WriteString("\n")
		writeInputs(out, "", d.Open)
	}
	out.WriteString("\n")
	line(out, "Rules")
	writeRules(out, newView(core, d.Fixed, d.Open).rules(), "\n")
}

func writeBinding(out *bytes.Buffer, b *rap.ResolvedBinding) {
	line(out, b.ID+": "+heading(b.PolicyID, b.PolicyTitle))
	if b.Policy == rap.RenderSecrets {
		writeSecrets(out, b.Parameters)
		return
	}
	parameters := b.Parameters
	if len(b.Open) > 0 {
		writeInputs(out, "  ", b.Open)
		parameters = b.Fixed
	}
	writeRules(out, newView(b.Policy, parameters, b.Open).rules(), "")
}

func heading(id, title string) string {
	if title == "" {
		return id
	}
	return title + "  [" + id + "]"
}

func line(out *bytes.Buffer, text string) {
	out.WriteString(strings.TrimRight(printable(text), " ") + "\n")
}

// writeInputs lists the variables to fill in, the required ones first.
func writeInputs(out *bytes.Buffer, indent string, open []rap.Variable) {
	open = slices.Clone(open)
	slices.SortStableFunc(open, func(a, b rap.Variable) int {
		switch {
		case a.Required == b.Required:
			return 0
		case a.Required:
			return -1
		}
		return 1
	})
	names, types := 0, 0
	for _, v := range open {
		names, types = max(names, width(v.Name)), max(types, len(v.Type))
	}
	line(out, indent+inputsTitle)
	for _, v := range open {
		text := indent + "  " + pad(v.Name, names) + "  " + flags(v.Required, v.Secret) + "  " + pad(string(v.Type), types)
		switch {
		case v.Required:
		case v.Secret:
			text += "  (default=<secret>)"
		default:
			text += "  (default=" + defaultText(v.Default) + ")"
		}
		line(out, text)
	}
}

func flags(required, secret bool) string {
	r := []byte("[--]")
	if required {
		r[1] = 'r'
	}
	if secret {
		r[2] = 's'
	}
	return string(r)
}

// writeSecrets lists the names in core.render.secrets.
func writeSecrets(out *bytes.Buffer, secrets []rap.Parameter) {
	if len(secrets) == 0 {
		line(out, "  no secrets")
	}
	names := 0
	for _, p := range secrets {
		names = max(names, width(p.Name))
	}
	for _, p := range secrets {
		line(out, "  "+pad(p.Name, names)+"  "+flags(false, true))
	}
}

func width(s string) int { return utf8.RuneCountInString(printable(s)) }

// pad fills s with spaces. It counts what is printed.
func pad(s string, n int) string { return s + strings.Repeat(" ", n-width(s)) }

// writeRules numbers the rules and puts between between them.
func writeRules(out *bytes.Buffer, rules []shownRule, between string) {
	digits := len(strconv.Itoa(len(rules)))
	for i, r := range rules {
		if i > 0 {
			out.WriteString(between)
		}
		number := fmt.Sprintf("  %*d. ", digits, i+1)
		first := number + r.methods
		for _, address := range r.addresses {
			line(out, first+address)
			first = strings.Repeat(" ", len(number)+width(r.methods))
		}
		for _, d := range r.details {
			line(out, strings.Repeat(" ", len(number)+2)+d)
		}
	}
}

// defaultText prints the default of a variable: a list without brackets.
func defaultText(v any) string {
	if list, ok := v.([]any); ok && len(list) > 0 {
		return strings.TrimSuffix(strings.TrimPrefix(inline(list), "["), "]")
	}
	return inline(v)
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
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if err := e.Encode(v); err != nil {
			return "an object"
		}
		return strings.TrimSpace(b.String())
	}
	return fmt.Sprint(v)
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
