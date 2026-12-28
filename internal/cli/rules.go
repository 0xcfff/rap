package cli

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/0xcfff/rap"
)

// shownRule is a rule in the form of a request.
type shownRule struct {
	methods   string // with a space at the end, or empty
	addresses []string
	details   []string // headers and notes
}

// view turns the parameters of a core policy into rules. A variable is written
// as <name>, and so is a parameter with a secret value.
type view struct {
	core       string
	parameters map[string]rap.Parameter
	open       map[string]bool // the names that expressions can have
}

func newView(core string, parameters []rap.Parameter, open []rap.Variable) *view {
	v := &view{core: core, parameters: map[string]rap.Parameter{}, open: map[string]bool{"id": true}}
	for _, p := range parameters {
		v.parameters[p.Name] = p
	}
	for _, o := range open {
		v.open[o.Name] = true
	}
	return v
}

func (v *view) rules() []shownRule {
	switch v.core {
	case "core.http.bearer":
		header := map[string]any{"header": v.value("header"), "prefix": v.value("prefix")}
		return []shownRule{v.request(v.value("hosts"), v.fields(header), v.text("token"))}
	case "core.http.basic":
		basic := map[string]any{"basic": map[string]any{"username": v.value("username")}}
		return []shownRule{v.request(v.value("hosts"), v.fields(basic), v.text("password"))}
	case "core.http.token":
		var r []shownRule
		for _, item := range entries(v.value("rules")) {
			rule, ok := item.(map[string]any)
			if !ok { // a variable, or a secret as a whole
				r = append(r, shownRule{addresses: []string{inline(item)}})
				continue
			}
			r = append(r, v.request(rule["host"], rule, v.text("token")))
		}
		return r
	case "core.db.postgres":
		return []shownRule{v.database()}
	}
	// A core policy that is new: nothing is left out.
	r := shownRule{addresses: []string{v.core}}
	for name := range v.parameters {
		r.details = append(r.details, name+": "+inline(v.value(name)))
	}
	slices.Sort(r.details)
	return []shownRule{r}
}

// fields returns the rule of a policy that has only one place for the secret.
func (v *view) fields(place map[string]any) map[string]any {
	return map[string]any{
		"methods": v.value("methods"), "paths": v.value("paths"), "require": v.value("require"), "in": []any{place},
	}
}

// value returns a parameter with <name> for every variable. A parameter that is
// only the open variable of the same name is not among the parameters.
func (v *view) value(name string) any {
	p, ok := v.parameters[name]
	if !ok || p.Secret && !p.Expression {
		return "<" + name + ">"
	}
	return v.named(p.Value)
}

func (v *view) text(name string) string { return plainText(v.value(name)) }

var expression = regexp.MustCompile(`\{\{ \.([^{}]+) \}\}`)

// named replaces the expressions in a value.
func (v *view) named(value any) any {
	switch value := value.(type) {
	case string:
		return expression.ReplaceAllStringFunc(value, func(e string) string {
			if name := expression.FindStringSubmatch(e)[1]; v.open[name] {
				return "<" + name + ">"
			}
			return e
		})
	case []any:
		r := make([]any, len(value))
		for i, item := range value {
			r[i] = v.named(item)
		}
		return r
	case map[string]any:
		r := make(map[string]any, len(value))
		for name, item := range value {
			r[name] = v.named(item)
		}
		return r
	}
	return value
}

// plainText is inline without quotes around a text.
func plainText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return inline(v)
}

// entries returns the items of a list, or what stands in place of one.
func entries(v any) []any {
	if list, ok := v.([]any); ok {
		return list
	}
	return []any{v}
}

func texts(v any) []string {
	var r []string
	for _, item := range entries(v) {
		r = append(r, plainText(item))
	}
	return r
}

const (
	tokenPlace = "<token>" // in the paths of a rule
	anyPath    = "/*"
)

// request shows a rule for HTTP that has all its fields. hosts is one host or a
// list.
func (v *view) request(hosts any, rule map[string]any, secret string) shownRule {
	r := shownRule{methods: strings.Join(texts(rule["methods"]), "|") + " "}
	if r.methods == "* " {
		r.methods = "ANY "
	}
	places, paths := entries(rule["in"]), texts(rule["paths"])
	exact := exactPaths(places)
	query := ""
	switch place, _ := places[0].(map[string]any); {
	case exact != nil && rule["require"] == true && slices.Equal(paths, []string{anyPath}):
		// A request without the token is refused, so only these are left.
		paths, places = exact, nil
	case exact != nil && !slices.ContainsFunc(paths, func(path string) bool { return !isWithin(path, exact) }):
		places = nil
	case len(places) == 1 && place["query"] != nil:
		query, places = queryText(place["query"], secret), nil
	}
	if hasExact(rule["in"]) {
		for i := range paths {
			paths[i] = strings.ReplaceAll(paths[i], tokenPlace, secret)
		}
	}
	for _, host := range texts(hosts) {
		for _, path := range paths {
			r.addresses = append(r.addresses, "https://"+hostText(host)+path+query)
		}
	}
	for i, place := range places {
		text := placeText(place, secret)
		if i > 0 {
			text = "or " + text
		}
		r.details = append(r.details, text)
	}
	switch require := rule["require"]; require {
	case true:
	case false:
		r.details = append(r.details, "or no token")
	default:
		r.details = append(r.details, "or no token if "+plainText(require)+" is false")
	}
	return r
}

// exactPaths returns the paths with the token if each place is one, else nil.
func exactPaths(places []any) []string {
	var r []string
	for _, item := range places {
		place, _ := item.(map[string]any)
		path, _ := place["path"].(string)
		if !strings.Contains(path, tokenPlace) {
			return nil
		}
		r = append(r, path)
	}
	return r
}

func hasExact(in any) bool {
	return slices.ContainsFunc(entries(in), func(place any) bool { return exactPaths([]any{place}) != nil })
}

// isWithin reports whether path is one of the patterns or below one of them.
func isWithin(path string, patterns []string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		folder, isFolder := strings.CutSuffix(pattern, anyPath)
		return path == pattern || isFolder && (path == folder || strings.HasPrefix(path, folder+"/"))
	})
}

func placeText(v any, secret string) string {
	place, ok := v.(map[string]any)
	if !ok {
		return secret + " in " + inline(v) // a variable
	}
	if header, ok := place["header"]; ok {
		prefix := plainText(place["prefix"])
		if strings.TrimLeft(prefix, " ") != prefix {
			prefix = inline(prefix)
		}
		return plainText(header) + ": " + prefix + secret
	}
	if query, ok := place["query"]; ok {
		return queryText(query, secret)
	}
	if basic, ok := place["basic"]; ok {
		user := basic
		if fields, ok := basic.(map[string]any); ok {
			user = fields["username"]
		}
		return "Authorization: Basic base64(" + inline(user) + ":" + secret + ")"
	}
	if place["path"] == true {
		return secret + " in the path"
	}
	return secret + " in the path " + strings.ReplaceAll(plainText(place["path"]), tokenPlace, secret)
}

func queryText(name any, secret string) string {
	return "?" + escape(plainText(name), "&=+#") + "=" + secret
}

// hostText puts an IPv6 address without a port in brackets, as in every URL.
func hostText(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		return "[" + host + "]"
	}
	return host
}

var hostWithPort = regexp.MustCompile(`^(\[.*\]|[^:]*):([0-9]+)$`)

// database shows a connection as a URL for libpq. If a host cannot stand in the
// usual place, such as the folder of a socket, all go behind the question mark.
func (v *view) database() shownRule {
	var hosts, ports, servers []string
	isPlain := true
	for _, host := range splitHosts(v.text("host")) {
		port := v.text("port")
		if m := hostWithPort.FindStringSubmatch(host); m != nil {
			host, port = m[1], m[2]
		}
		isPlain = isPlain && host != "" && !strings.ContainsAny(host[:1], "/@")
		hosts, ports, servers = append(hosts, host), append(ports, port), append(servers, hostText(host)+":"+port)
	}
	server, query := strings.Join(servers, ","), ""
	if !isPlain {
		server, query = "", "?host="+escape(strings.Join(hosts, ","), "&#")+"&port="+strings.Join(ports, ",")
	}
	return shownRule{
		addresses: []string{"postgres://" + escape(v.text("username"), "/:@?#") + ":" + v.text("password") + "@" + server +
			"/" + escape(v.text("database"), "/?#") + query},
		details: []string{"sslmode: " + v.text("sslmode")},
	}
}

// splitHosts splits a list at its commas, but not inside <...>.
func splitHosts(list string) []string {
	hosts, depth := []string{""}, 0
	for _, r := range list {
		switch r {
		case '<':
			depth++
		case '>':
			depth--
		case ',':
			if depth <= 0 {
				hosts = append(hosts, "")
				continue
			}
		}
		hosts[len(hosts)-1] += string(r)
	}
	return hosts
}

var nameOrText = regexp.MustCompile(`<[^<>]*>|[^<]+|<`)

// escape writes the given characters, spaces and % as in a URL, so that a part
// of an address cannot look like another one. It leaves <...> as it is.
func escape(s, special string) string {
	return nameOrText.ReplaceAllStringFunc(s, func(part string) string {
		if len(part) > 1 && part[0] == '<' {
			return part
		}
		var b strings.Builder
		for i := range len(part) {
			if c := part[i]; c == ' ' || c == '%' || strings.IndexByte(special, c) >= 0 {
				fmt.Fprintf(&b, "%%%02X", c)
				continue
			}
			b.WriteByte(part[i])
		}
		return b.String()
	})
}
