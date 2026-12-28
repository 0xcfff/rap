package render

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"text/template"

	sprig "github.com/go-task/slim-sprig/v3"
	"go.yaml.in/yaml/v3"
)

// funcs returns the functions that the template text can call. Templates may
// come from other repositories, so nothing here reads the environment, files
// or the network. What remains from outside is the clock, the local time zone
// and random numbers.
func funcs(text string) template.FuncMap {
	m := sprig.TxtFuncMap()
	for _, name := range []string{"env", "expandenv", "getHostByName"} {
		delete(m, name)
	}
	m["toYaml"] = toYaml
	m["envName"] = envName
	m["fail"] = failWith(text)

	// These would print null as "<no value>", "<nil>" or nothing.
	toString := m["toString"].(func(any) string)
	m["toString"] = func(v any) (string, error) {
		return present("toString", func(a ...any) string { return toString(a[0]) })(v)
	}
	for _, name := range []string{"quote", "squote", "cat"} {
		m[name] = present(name, m[name].(func(...any) string))
	}
	m["print"] = present("print", fmt.Sprint)
	m["println"] = present("println", fmt.Sprintln)
	m["html"] = present("html", template.HTMLEscaper)
	m["js"] = present("js", template.JSEscaper)
	m["urlquery"] = present("urlquery", template.URLQueryEscaper)
	m["printf"] = func(format string, args ...any) (string, error) {
		return present("printf", func(a ...any) string { return fmt.Sprintf(format, a...) })(args...)
	}
	return m
}

// present makes f fail if an argument is null.
func present(name string, f func(...any) string) func(...any) (string, error) {
	return func(args ...any) (string, error) {
		for _, a := range args {
			if a == nil {
				return "", missing("an argument of " + name)
			}
		}
		return f(args...), nil
	}
}

func toYaml(v any) (string, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// envName turns a name into one for an environment variable.
func envName(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.ToUpper(name))
}

// failWith returns the function fail. It shows the message only if the
// template has it as a literal; a computed one may contain a secret.
func failWith(text string) func(string) (string, error) {
	return func(message string) (string, error) {
		if strings.Contains(text, strconv.Quote(message)) || strings.Contains(text, "`"+message+"`") {
			return "", safeError(message)
		}
		return "", safeError("the template called fail; its message is hidden, as it may contain a secret")
	}
}
