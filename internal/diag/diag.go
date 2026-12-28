// Package diag holds the error type that every part of rap reports problems
// with in a user's files.
package diag

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Error is a problem in a file. Reason never contains a secret or a value that
// might be one: name the field, not what is in it.
type Error struct {
	File   string // as the user can find it: a path, a policy address or, for one made in code, the binding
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

// FileError reports that the file system failed for a user's file.
func FileError(file string, err error) *Error {
	return &Error{File: file, Reason: FileCause(err).Error()}
}

// FileCause returns an error of the file system without operation and path, for
// messages that name the file themselves.
func FileCause(err error) error {
	if p, ok := errors.AsType[*fs.PathError](err); ok {
		return p.Err
	}
	if l, ok := errors.AsType[*os.LinkError](err); ok {
		return l.Err
	}
	return err
}

var name = regexp.MustCompile(`^[\pL_][\pL\p{Nd}_-]{0,63}$`)

// IsName reports whether s looks like the name of a field or variable. If it
// does not, it may be a value in the wrong place, and no message shows it.
func IsName(s string) bool { return name.MatchString(s) }

// Printable returns a text from somebody else for a message, in quotes if a
// terminal could act on it.
func Printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
}

// Join returns the path of a field inside the one at path. Every path with a
// name from a user's file is made with it: Errorf shows a key that is not a
// name as "(hidden)", but still finds its line.
func Join(path, key string) string {
	if !IsName(key) {
		key = "\x00" + strings.ReplaceAll(key, "\x00", "\x01") + "\x00"
	}
	if path == "" {
		return key
	}
	return path + "." + key
}

var hiddenKey = regexp.MustCompile("\x00[^\x00]*\x00")

// Source says where a document came from, so that later stages can report
// errors at the right field without knowing about YAML. The zero value is
// usable in tests.
type Source struct {
	File string
	// Prefix is the path of the document's root inside the file, such as
	// "bindings[1]" for an entry of a list. Usually empty.
	Prefix string
	// Lines maps full field paths, made with Join and Prefix included, to line
	// numbers.
	Lines map[string]int
	// Written returns the text of the number at a full field path if it is written
	// differently from how rap writes the number, and "" otherwise. It can be nil.
	// It is a function because a number can be a secret, and package fmt prints a
	// map.
	Written func(path string) string
	// InCode is set for a binding that is in no file. File is then its name. It is
	// also set for options.
	InCode bool
}

// Errorf returns an *Error for a field, given relative to the document, such
// as "parameters.token"; use Join for names from a user's file. An unknown line falls back to that of the closest
// enclosing field.
func (s Source) Errorf(field, format string, args ...any) error {
	full := s.full(field)
	return &Error{File: s.File, Line: s.line(full), Field: hiddenKey.ReplaceAllString(full, "(hidden)"), Reason: fmt.Sprintf(format, args...)}
}

// full returns the path of a field from the start of the file.
func (s Source) full(field string) string {
	switch {
	case s.Prefix == "":
		return field
	case field == "":
		return s.Prefix
	}
	return s.Prefix + "." + field
}

// WrittenAt is Written for a field as in Errorf.
func (s Source) WrittenAt(field string) string {
	if s.Written == nil {
		return ""
	}
	return s.Written(s.full(field))
}

// Position returns the file and, if it is known, the line of the document.
func (s Source) Position() string {
	if line := s.line(s.Prefix); line > 0 {
		return fmt.Sprintf("%s:%d", s.File, line)
	}
	return s.File
}

// NameErrorf returns an *Error about the name of a field in the map at path,
// such as an unknown one. If it does not look like a name, the error says only
// that.
func (s Source) NameErrorf(path, name, format string, args ...any) error {
	field := Join(path, name)
	if IsName(name) {
		return s.Errorf(field, format, args...)
	}
	e := s.Errorf(path, "has a field with a wrong name").(*Error)
	e.Line = s.Errorf(field, "").(*Error).Line
	return e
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
