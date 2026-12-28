package policy

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// fill is what a variable has put into a text that has more than the variable.
type fill struct {
	name, text string
	at         int  // where it starts in the scalar
	standIn    bool // text says nothing about the value
	// ownDefault is set for the default that the policy with the text gives.
	ownDefault bool
}

// filling marks v as what the variable name puts into a text. at is where the
// policy uses the variable there.
func (v *value) filling(name string, at origin) *value {
	r := *v
	switch v.kind {
	case scalar:
		isOwn := v.isDefault && v.source.File == at.source.File && v.source.Prefix == at.source.Prefix
		r.fills = append(slices.Clip(v.fills), fill{name: name, text: formatScalar(v.scalar), standIn: v.standIn, ownDefault: isOwn})
	case reference: // marked when it gets a value, which then stands at the same place
		r.origin = at
	case text: // the same for an open variable in it
		r.items = nil
		isOpen := !slices.ContainsFunc(v.items, func(c *value) bool { return c.kind != reference })
		for _, c := range v.items {
			if isOpen || c.kind != reference {
				c = c.filling(name, at)
			}
			r.items = append(r.items, c)
		}
	}
	return &r
}

// filled is a text with what variables have put into it, also if it is partly open.
type filled struct {
	text    string
	written []bool // for each byte, whether the policy itself has it
	fills   []fill // with their places in text, without stand-ins
}

func newFilled(v *value) filled {
	parts := []*value{v}
	if v.kind == text {
		parts = v.items
	}
	var r filled
	for _, p := range parts {
		start, content := len(r.text), " " // for an open variable
		if p.kind == scalar {
			content = formatScalar(p.scalar)
		}
		r.text += content
		r.written = append(r.written, slices.Repeat([]bool{p.kind == scalar}, len(content))...)
		for _, f := range p.fills {
			f.at += start
			for i := range len(f.text) {
				r.written[f.at+i] = false
			}
			if !f.standIn {
				r.fills = append(r.fills, f)
			}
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
	host := newFilled(v)
	for _, f := range host.fills {
		if strings.Contains(f.text, "..") || strings.ContainsFunc(f.text, func(r rune) bool {
			return !isAlphanumeric(r) && !strings.ContainsRune("-_.", r)
		}) {
			return v.errorf("%s fills only a part of this host, so its value can have only letters, digits, '-', '_' and '.', and no '..'", f.name)
		}
		if err := checkFillNotEmpty(v, f, "host"); err != nil {
			return err
		}
		if strings.Contains(f.text, ".") && host.isAtEnd(f) {
			return v.errorf("%s is at the end of this host, so its value must not have a '.', which could change the domain", f.name)
		}
	}
	// The host of a database can be the folder of a socket.
	if s, ok := v.scalar.(string); ok && len(host.fills) > 0 && strings.Contains(s, "/") {
		for part := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == '/' || r == ',' }) {
			if part == "." || part == ".." {
				return v.errorf("%s fills only a part of this host, so its value must not make the parts . and .. of a folder", host.fills[0].name)
			}
		}
	}
	return nil
}

// isAtEnd reports whether the policy writes no dot after f in the same host, so
// that f, maybe with other values, is the end of the domain. A port or another
// host of a list can follow. The folder of a socket has no domain.
func (h filled) isAtEnd(f fill) bool {
	for i := f.at - 1; i >= 0; i-- {
		if h.written[i] && h.text[i] == ',' {
			break
		}
		if h.written[i] && h.text[i] == '/' {
			return false
		}
	}
	for i := f.at + len(f.text); i < len(h.text); i++ {
		if h.written[i] && strings.IndexByte(".,:", h.text[i]) >= 0 {
			return h.text[i] != '.'
		}
	}
	return true
}

// checkFillNotEmpty refuses an empty value: "/tenants{{ .tenant }}/*" would then
// allow all tenants. The policy that has the text can mean that with its default.
func checkFillNotEmpty(v *value, f fill, of string) error {
	if f.text != "" || f.ownDefault {
		return nil
	}
	return v.errorf("%s fills only a part of this %s, so its value must not be empty; only a default in the policy with this %[2]s can be", f.name, of)
}

// checkPathFills leaves "." and ".." to pathProblem, which sees what is around
// the value.
func checkPathFills(v *value) error {
	for _, f := range newFilled(v).fills {
		_, err := url.PathUnescape(f.text)
		isPart, isPlain := err == nil, true
		for text := range decodings(f.text) {
			isPart = isPart && !strings.ContainsAny(text, `/\*?#<>`) && !cutEncoding.MatchString(text)
			isPlain = isPlain && !strings.ContainsFunc(text, becomesDotOrSlash)
		}
		if !isPart {
			return v.errorf(`%s fills only a part of this path, so its value cannot have /, \, *, ?, #, <, > or an incomplete %%, not even encoded`, f.name)
		}
		if !isPlain {
			return v.errorf(`%s fills only a part of this path, so its value cannot have a character that some servers read as '.', '/' or '\', such as a fullwidth one`, f.name)
		}
		if err := checkFillNotEmpty(v, f, "path"); err != nil {
			return err
		}
	}
	return nil
}

// cutEncoding matches a value that what follows it could complete to an encoded
// character.
var cutEncoding = regexp.MustCompile(`%[0-9A-Fa-f]?$`)

// becomesDotOrSlash reports whether the compatibility forms of Unicode, NFKC and
// NFKD, make a text with '.', '/' or '\' of r. The list is that of Unicode 14.
func becomesDotOrSlash(r rune) bool {
	switch {
	case 0x2024 <= r && r <= 0x2026, // dot leaders and the ellipsis
		r == 0x2100, r == 0x2101, r == 0x2105, r == 0x2106, // such as a/c
		0x2488 <= r && r <= 0x249b, r == 0x1f100, // numbers with a full stop
		r == 0x33c2, r == 0x33c7, r == 0x33d8, // a.m., Co., p.m.
		r == 0xfe19, r == 0xfe30, r == 0xfe52, r == 0xfe68, // vertical and small forms
		r == 0xff0e, r == 0xff0f, r == 0xff3c: // fullwidth
		return true
	}
	return false
}
