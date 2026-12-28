package policy

import (
	"net/url"
	"strings"
)

// tokenPlace stands for the token in a path, as in "/bot<token>/*". The token is
// taken to be at least one character long and without a slash.
const tokenPlace = "<token>"

// checkPathPlace checks path in an entry of in: true if the place is not known,
// or else a path with the place in it.
func checkPathPlace(v *value) error {
	if v.scalar == true {
		return nil
	}
	s, ok := v.scalar.(string)
	if !ok {
		return v.errorf("must be true or a path with %s, such as /bot%[1]s/*; leave it out otherwise", tokenPlace)
	}
	if err := checkPath(v); err != nil {
		return err
	}
	if strings.Count(s, tokenPlace) != 1 {
		return v.errorf("must have %s exactly once, such as /bot%[1]s/*, or be true if the place is not known", tokenPlace)
	}
	return nil
}

// exactPlaces returns the paths with the token, if a rule allows it nowhere
// else, and nil otherwise. Some can still be open.
func exactPlaces(rule *value) []*value {
	in := rule.fields["in"]
	if in == nil || in.kind != array {
		return nil
	}
	var r []*value
	for _, place := range in.items {
		path := place.fields["path"]
		if path == nil || path.scalar == true {
			return nil
		}
		r = append(r, path)
	}
	return r
}

// checkPlacesInPaths reports a place in the path that no request allowed by the
// paths of the rule can have. It says nothing if some of the paths are open.
func checkPlacesInPaths(rule *value) error {
	paths, in := rule.fields[pathsVar.name], rule.fields["in"]
	if paths == nil || in == nil || in.kind != array {
		return nil
	}
	known := knownTexts(paths)
	if len(known) == 0 || len(known) < len(paths.items) {
		return nil
	}
	for i, place := range in.items {
		for _, path := range knownTexts(place.fields["path"]) {
			if len(both([]string{path}, known, commonPath)) == 0 {
				return paths.errorf("none can match in[%d].path, where the token is", i)
			}
		}
	}
	return nil
}

// tokenPaths returns the paths of requests that can have the token of a rule, as
// far as they are known.
func tokenPaths(rule *value) []string {
	paths := knownTexts(rule.fields[pathsVar.name])
	exact := exactPlaces(rule)
	if exact == nil {
		return paths
	}
	var places []string
	for _, p := range exact {
		places = append(places, knownTexts(p)...)
	}
	return both(places, paths, commonPath)
}

// covers reports whether what path matches can be matched by pattern. For paths
// without tokenPlace that is certain.
func covers(pattern, path string) bool {
	want, isFolder := pathParts(pattern)
	got, gotFolder := pathParts(path)
	if len(got) < len(want) || !isFolder && (gotFolder || len(got) > len(want)) {
		return false
	}
	for i := range want {
		if !samePart(want[i], got[i]) {
			return false
		}
	}
	return true
}

// pathParts returns what is between the slashes, without a final *.
func pathParts(path string) (parts []string, isFolder bool) {
	path, isFolder = strings.CutSuffix(path, "/*")
	return strings.Split(path, "/")[1:], isFolder
}

// samePart reports whether two parts of paths can be the same with some token,
// however they are encoded.
func samePart(a, b string) bool {
	aStart, aEnd, aOpen := aroundToken(a)
	bStart, bEnd, bOpen := aroundToken(b)
	switch {
	case aOpen && bOpen:
		return (strings.HasPrefix(aStart, bStart) || strings.HasPrefix(bStart, aStart)) &&
			(strings.HasSuffix(aEnd, bEnd) || strings.HasSuffix(bEnd, aEnd))
	case bOpen:
		return samePart(b, a)
	case aOpen:
		return len(bStart) > len(aStart)+len(aEnd) && strings.HasPrefix(bStart, aStart) && strings.HasSuffix(bStart, aEnd)
	}
	return aStart == bStart
}

// aroundToken returns the texts before and after the token, decoded.
func aroundToken(part string) (start, end string, found bool) {
	i := strings.Index(part, tokenPlace)
	if i < 0 {
		return decoded(part), "", false
	}
	return decoded(part[:i]), decoded(part[strings.LastIndex(part, tokenPlace)+len(tokenPlace):]), true
}

// decoded returns a part of a path without percent-encoding, only to compare it.
func decoded(part string) string {
	if text, err := url.PathUnescape(part); err == nil {
		return text
	}
	return part
}
