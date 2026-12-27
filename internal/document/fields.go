package document

import (
	"cmp"
	"errors"
	"maps"
	"regexp"
	"slices"

	"github.com/0xcfff/rap/internal/diag"
)

// problems collects what is wrong in a file, so that it is reported at once.
type problems []*diag.Error

// err returns the problems in the order of their lines, or nil.
func (p problems) err() error {
	slices.SortStableFunc(p, func(a, b *diag.Error) int { return cmp.Compare(a.Line, b.Line) })
	errs := make([]error, len(p))
	for i, e := range p {
		errs[i] = e
	}
	return errors.Join(errs...)
}

// fields reads the fields of one map and checks their types. A field that is
// null counts as not given. After a problem the zero value is returned.
type fields struct {
	src      diag.Source
	path     string // of the map, relative to src
	data     map[string]any
	problems *problems
}

func (f fields) add(name, format string, args ...any) {
	*f.problems = append(*f.problems, f.problem(join(f.path, name), format, args...))
}

func (f fields) problem(path, format string, args ...any) *diag.Error {
	return f.src.Errorf(path, format, args...).(*diag.Error)
}

var plainName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)

// addName reports a problem with the name of a field. A name that does not
// look like one may be a value in the wrong place, so it is not shown.
func (f fields) addName(name, reason string) {
	if plainName.MatchString(name) {
		f.add(name, "%s", reason)
		return
	}
	e := f.problem(f.path, "has a field with a wrong name")
	e.Line = f.problem(join(f.path, name), "").Line
	*f.problems = append(*f.problems, e)
}

// only reports all fields but the given ones.
func (f fields) only(names ...string) {
	for _, name := range f.names() {
		if !slices.Contains(names, name) {
			f.addName(name, "unknown field")
		}
	}
}

func (f fields) names() []string {
	return slices.Sorted(maps.Keys(f.data))
}

// text reads a required string.
func (f fields) text(name string) string {
	switch v := f.data[name].(type) {
	case nil:
		f.add(name, "is required")
	case string:
		if v == "" {
			f.add(name, "is required")
		}
		return v
	default:
		f.add(name, "must be a string")
	}
	return ""
}

// object reads an optional map.
func (f fields) object(name string) map[string]any {
	switch v := f.data[name].(type) {
	case nil:
	case map[string]any:
		return v
	default:
		f.add(name, "must be a map")
	}
	return nil
}

// sub returns the fields of an optional map, and false if it is something else.
func (f fields) sub(name string) (fields, bool) {
	before := len(*f.problems)
	m := f.object(name)
	return fields{f.src, join(f.path, name), m, f.problems}, len(*f.problems) == before
}
