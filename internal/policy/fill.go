package policy

import (
	"errors"
	"net/url"
	"slices"
	"strings"
)

// fill is what a variable has put into a text that has more than the variable.
type fill struct{ name, text string }

// filling marks v as what the variable name puts into a text. What is only a
// stand-in is not marked: it says nothing about the value.
func (v *value) filling(name string) *value {
	r := *v
	switch {
	case v.standIn:
	case v.kind == scalar:
		r.fills = append(slices.Clip(v.fills), fill{name, formatScalar(v.scalar)})
	case v.kind == text: // an open variable in it is marked when it gets a value
		r.items = nil
		for _, c := range v.items {
			r.items = append(r.items, c.filling(name))
		}
	}
	return &r
}

// allFills returns the fills of a text, also of one that is partly open.
func (v *value) allFills() []fill {
	r := v.fills
	if v.kind == text {
		for _, c := range v.items {
			r = append(slices.Clip(r), c.fills...)
		}
	}
	return r
}

// checkFills is the only place that limits what a variable can do to the hosts
// and paths of a policy, whoever gives the value: a binding, a profile, a
// default or another policy. A policy that writes "{{ .shard }}.db.example.com"
// allows any shard, but no other host, so the value must not end the part that
// it stands in. A variable that is the whole value leaves the choice to the
// other side and is not limited here.
//
// A new parameter with a host or path belongs here too.
func checkFills(params map[string]*value) error {
	var errs []error
	each := func(v *value, check func(*value) error) {
		for _, item := range entries(v) {
			errs = append(errs, check(item))
		}
	}
	each(params["host"], checkHostFills)
	each(params["hosts"], checkHostFills)
	each(params[pathsVar.name], checkPathFills)
	for _, rule := range entries(params["rules"]) {
		each(rule.fields["host"], checkHostFills)
		each(rule.fields[pathsVar.name], checkPathFills)
		for _, place := range entries(rule.fields["in"]) {
			each(place.fields["path"], checkPathFills)
		}
	}
	return errors.Join(errs...)
}

func checkHostFills(v *value) error {
	fills := v.allFills()
	for _, f := range fills {
		if strings.Contains(f.text, "..") || strings.ContainsFunc(f.text, func(r rune) bool {
			return !isAlphanumeric(r) && !strings.ContainsRune("-_.", r)
		}) {
			return v.errorf("%s fills only a part of this host, so its value can have only letters, digits, '-', '_' and '.', and no '..'", f.name)
		}
	}
	// The host of a database can be the folder of a socket.
	if s, ok := v.scalar.(string); ok && len(fills) > 0 && strings.Contains(s, "/") {
		for part := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == '/' || r == ',' }) {
			if part == "." || part == ".." {
				return v.errorf("%s fills only a part of this host, so its value must not make the parts . and .. of a folder", fills[0].name)
			}
		}
	}
	return nil
}

// checkPathFills leaves "." and ".." to pathProblem, which sees what is around
// the value.
func checkPathFills(v *value) error {
	for _, f := range v.allFills() {
		if !isPathPart(f.text) {
			return v.errorf(`%s fills only a part of this path, so its value cannot have /, \, *, ?, #, <, > or an incomplete %%, not even encoded`, f.name)
		}
	}
	return nil
}

// isPathPart looks at the text, at what it means, and at what that means: a proxy
// and the server behind it may both decode.
func isPathPart(text string) bool {
	for {
		decoded, err := url.PathUnescape(text)
		switch {
		case err != nil || strings.ContainsAny(text, `/\*?#<>`):
			return false
		case decoded == text:
			return true
		}
		text = decoded
	}
}
