package render

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
)

// safeError is a reason that contains no value from the data.
type safeError string

func (e safeError) Error() string { return string(e) }

var (
	callFailed = regexp.MustCompile(`>: error calling (\w+): `)
	// harmless are the messages of text/template that name only types and
	// fields. Others, such as "range can't iterate over ...", quote the data.
	harmless = regexp.MustCompile(`>: (` + strings.Join([]string{
		`can't evaluate field \w+ in type [\w.*{}\[\] ]+`,
		`nil pointer evaluating [\w.*{}\[\] ]+`,
		`invalid value; expected [\w.*{}\[\] ]+`,
		`wrong type for value; expected [\w.*{}\[\] ]+; got [\w.*{}\[\] ]+`,
		`wrong number of args for \w+: want (at least )?\d+ got \d+`,
		`template "[\w./-]+" not defined`,
	}, "|") + `)$`)
)

// parseError converts an error about the template's own text. No data is
// involved yet, so the message is safe.
func parseError(name string, err error) error {
	line, rest := position(name, err)
	return &diag.Error{File: name, Line: line, Reason: strings.TrimPrefix(rest, " ")}
}

// execError converts an error of a running template. The message can quote
// arguments, whole, in part or encoded, so only known parts of it are used.
func execError(name string, err error) error {
	line, rest := position(name, err)
	d := &diag.Error{File: name, Line: line, Reason: "the template failed; the message is hidden, as it may contain a secret"}
	var safe safeError
	if errors.As(err, &safe) {
		d.Reason = safe.Error()
	} else if m := callFailed.FindStringSubmatch(rest); m != nil {
		d.Reason = "the function " + m[1] + " failed; its message is hidden, as it may contain a secret"
	} else if m := harmless.FindStringSubmatch(rest); m != nil {
		d.Reason = m[1]
	}
	return d
}

// position splits "template: NAME:LINE:..." into the line and what follows.
func position(name string, err error) (int, string) {
	rest := strings.TrimPrefix(err.Error(), "template: "+name+":")
	number, after, _ := strings.Cut(rest, ":")
	line, convErr := strconv.Atoi(number)
	if convErr != nil {
		return 0, rest
	}
	return line, after
}
