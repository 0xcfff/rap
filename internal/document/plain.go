package document

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
)

// HiddenSecret is written in place of a secret.
const HiddenSecret = "<secret>"

// SecretValue is a secret that was given in code. Package fmt, log/slog, JSON
// and YAML write it as "<secret>". It holds a function and not the value,
// because fmt looks into the unexported fields of a struct that contains it.
type SecretValue struct {
	reveal func() (any, error)
}

// NewSecret returns v, copied, as a secret.
func NewSecret(v any) SecretValue {
	plain, problem := toPlain(v, false)
	return SecretValue{func() (any, error) {
		if problem != nil {
			return nil, errors.New(problem.reason) // without the place: names in it can be secret too
		}
		return plain, nil
	}}
}

// IsZero reports whether s was not made with NewSecret.
func (s SecretValue) IsZero() bool { return s.reveal == nil }

// Reveal returns the plain Go value. The error does not quote it.
func (s SecretValue) Reveal() (any, error) {
	if s.reveal == nil {
		return nil, errors.New("is an empty SecretValue: make it with rap.Secret")
	}
	return s.reveal()
}

// Format implements fmt.Formatter for every verb.
func (s SecretValue) Format(f fmt.State, _ rune) { io.WriteString(f, HiddenSecret) }

func (s SecretValue) String() string { return HiddenSecret }

// MarshalText implements encoding.TextMarshaler, which JSON and YAML use.
func (s SecretValue) MarshalText() ([]byte, error) { return []byte(HiddenSecret), nil }

// Parameters copies the parameters of a binding made in code and turns them
// into plain Go values. A SecretValue stays as it is; it must be a whole
// parameter. src is the binding, for errors.
func Parameters(src diag.Source, m map[string]any) (map[string]any, error) {
	r := make(map[string]any, len(m))
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(m)) {
		field := diag.Join("parameters", name)
		if s, ok := m[name].(SecretValue); ok {
			if _, err := s.Reveal(); err != nil {
				errs = append(errs, src.Errorf(field, "%v", err))
			}
			r[name] = s
			continue
		}
		v, problem := toPlain(m[name], false)
		if problem != nil {
			errs = append(errs, src.Errorf(field+problem.path, "%s", problem.reason))
		}
		r[name] = v
	}
	return r, errors.Join(errs...)
}

// Metadata is Parameters for the metadata, which cannot hold a secret.
func Metadata(src diag.Source, m map[string]any) (map[string]any, error) {
	r := make(map[string]any, len(m))
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(m)) {
		v, problem := toPlain(m[name], true)
		if problem != nil {
			errs = append(errs, src.Errorf(diag.Join("metadata", name)+problem.path, "%s", problem.reason))
		}
		r[name] = v
	}
	return r, errors.Join(errs...)
}

// plainProblem says what is wrong with a part of a value.
type plainProblem struct {
	path   string // from the value to the part, such as "[1].name"
	reason string
}

// maxDepth limits how deep lists and maps can be nested. Without it a value that
// contains itself would never end; maxSize ends one that also grows wide.
const maxDepth = 1000

// toPlain copies v. anyNumber allows those that are infinite or no number, which
// metadata from a file can have too.
func toPlain(v any, anyNumber bool) (any, *plainProblem) {
	c := plainCopy{anyNumber: anyNumber}
	return c.value(v, "", 0)
}

type plainCopy struct {
	anyNumber bool
	size      int
}

// value converts a Go value. Named types, such as time.Duration, are
// refused: their text or number may not be what the caller means.
func (c *plainCopy) value(v any, path string, depth int) (any, *plainProblem) {
	fail := func(format string, args ...any) (any, *plainProblem) {
		return nil, &plainProblem{path, fmt.Sprintf(format, args...)}
	}
	if c.size++; depth > maxDepth || c.size > maxSize {
		return nil, &plainProblem{"", "is too large, or contains itself"}
	}
	switch v := v.(type) {
	case nil, bool, int:
		return v, nil
	case float64:
		if !c.anyNumber && (math.IsInf(v, 0) || math.IsNaN(v)) {
			return fail("is not a finite number")
		}
		return v, nil
	case string:
		c.size += len(v)
		return v, nil
	case int8:
		return int(v), nil
	case int16:
		return int(v), nil
	case int32:
		return int(v), nil
	case int64:
		if int64(int(v)) != v {
			return fail("is too large for a number")
		}
		return int(v), nil
	case uint8:
		return int(v), nil
	case uint16:
		return int(v), nil
	case uint32:
		return unsigned(uint64(v), fail)
	case uint:
		return unsigned(uint64(v), fail)
	case uint64:
		return unsigned(v, fail)
	case SecretValue:
		return fail("a rap.Secret can only be the whole value of a parameter")
	}
	r := reflect.ValueOf(v)
	switch {
	case r.Kind() == reflect.Slice && r.Type().Elem().Kind() != reflect.Uint8: // []byte can be text or numbers
		list := make([]any, 0, r.Len())
		for i := range r.Len() {
			item, problem := c.value(r.Index(i).Interface(), path+"["+strconv.Itoa(i)+"]", depth+1)
			if problem != nil {
				return nil, problem
			}
			list = append(list, item)
		}
		return list, nil
	case r.Kind() == reflect.Map && r.Type().Key() == reflect.TypeFor[string]():
		m := make(map[string]any, r.Len())
		keys := r.MapKeys()
		slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) })
		for _, k := range keys {
			c.size += len(k.String())
			item, problem := c.value(r.MapIndex(k).Interface(), path+"."+diag.Join("", k.String()), depth+1)
			if problem != nil {
				return nil, problem
			}
			m[k.String()] = item
		}
		return m, nil
	}
	return fail("is a Go value of type %T; use string, bool, an integer, float64, or a slice or map[string]… of them", v)
}

func unsigned(v uint64, fail func(string, ...any) (any, *plainProblem)) (any, *plainProblem) {
	if n := int(v); n >= 0 && uint64(n) == v {
		return n, nil
	}
	return fail("is too large for a number")
}
