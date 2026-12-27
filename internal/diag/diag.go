// Package diag holds the error type that every part of rap reports problems
// with in a user's files.
package diag

import (
	"errors"
	"fmt"
	"strings"
)

// ErrNotImplemented marks parts of the skeleton that are still missing.
var ErrNotImplemented = errors.New("not implemented")

// NotImplemented returns an error that names the missing part and matches
// ErrNotImplemented.
func NotImplemented(part string) error {
	return fmt.Errorf("%s: %w", part, ErrNotImplemented)
}

// Error is a problem in a file. Reason never contains a secret or a value that
// might be one: name the field, not what is in it.
type Error struct {
	File   string // as the user can find it: a path or a policy address
	Line   int    // 1-based; 0 if unknown
	Field  string // e.g. "bindings[1].parameters.token"; empty for the whole file
	Reason string
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString(e.File)
	if e.Line > 0 {
		fmt.Fprintf(&b, ":%d", e.Line)
	}
	if e.Field != "" {
		b.WriteString(": " + e.Field)
	}
	b.WriteString(": " + e.Reason)
	return b.String()
}

// Source says where a document came from, so that later stages can report
// errors at the right field without knowing about YAML. The zero value is
// usable in tests.
type Source struct {
	File string
	// Prefix is the path of the document's root inside the file, such as
	// "bindings[1]" for an entry of a list. Usually empty.
	Prefix string
	// Lines maps full field paths, Prefix included, to line numbers.
	Lines map[string]int
}

// Errorf returns an *Error for a field, given relative to the document, such
// as "parameters.token". An unknown line falls back to that of the closest
// enclosing field.
func (s Source) Errorf(field, format string, args ...any) error {
	full := field
	switch {
	case s.Prefix != "" && field != "":
		full = s.Prefix + "." + field
	case s.Prefix != "":
		full = s.Prefix
	}
	return &Error{File: s.File, Line: s.line(full), Field: full, Reason: fmt.Sprintf(format, args...)}
}

func (s Source) line(field string) int {
	for {
		if n, ok := s.Lines[field]; ok {
			return n
		}
		if field == "" {
			return 0
		}
		field = field[:max(strings.LastIndexAny(field, ".["), 0)]
	}
}
