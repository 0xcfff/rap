package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/paths"
)

var errTerminal = usagef("does not print secrets to a terminal; use --output with a file or a pipe, or try it with --fake-secrets")

// openOutput looks at the target of --output and returns the function that
// writes to it. It is called before any secret is read and changes nothing.
//
//   - A regular file, or a path where nothing is yet, is replaced as a whole.
//     Symbolic links are followed and kept.
//   - What is not a regular file, such as a pipe or /dev/null, is written to and
//     never replaced.
//   - Standard output under another name, such as /dev/stdout, is written to as
//     without --output, also if it goes to a file. A file behind another open
//     descriptor is refused: replacing it would surprise whoever has it open.
//   - A terminal is refused unless allowTerminal is set.
func openOutput(inv *Invocation, path string, allowTerminal bool) (func([]byte) error, error) {
	named := func(err error) error { return fmt.Errorf("cannot write %s: %w", path, diag.FileCause(err)) }
	write := func(f func([]byte) error) func([]byte) error {
		return func(data []byte) error {
			if err := f(data); err != nil {
				return named(err)
			}
			return nil
		}
	}

	target, isDescriptor, err := followLinks(path)
	if err != nil {
		return nil, named(err)
	}
	// Not target: the link of a descriptor for a pipe names no path.
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !isDescriptor && !os.IsPathSeparator(path[len(path)-1]):
		return write(func(data []byte) error { return replaceFile(target, data) }), nil
	case err != nil:
		return nil, named(err)
	case info.IsDir():
		return nil, named(errors.New("it is a folder"))
	case info.Mode().IsRegular() && !isDescriptor:
		return write(func(data []byte) error { return replaceFile(target, data) }), nil
	}

	open := func() (*os.File, error) { return os.OpenFile(path, os.O_WRONLY, 0) }
	if info.Mode()&os.ModeCharDevice != 0 {
		// Only an open file tells whether it is a terminal. It stays open, so
		// that what was checked is what is written to.
		f, err := open()
		if err != nil {
			return nil, named(err)
		}
		if !allowTerminal && inv.IsTerminal(f) {
			f.Close()
			return nil, errTerminal
		}
		open = func() (*os.File, error) { return f, nil }
	} else if isStdout(inv, info) {
		return write(func(data []byte) error { _, err := inv.Stdout.Write(data); return err }), nil
	} else if info.Mode().IsRegular() {
		return nil, named(errors.New("it is a file that is open already; give its own path"))
	}
	return write(func(data []byte) error {
		f, err := open()
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return errors.Join(err, f.Close())
	}), nil
}

// isStdout reports whether info is that of the standard output.
func isStdout(inv *Invocation, info fs.FileInfo) bool { return isStream(inv.Stdout, info) }

// isStream reports whether info is that of a stream, which may be no file.
func isStream(stream any, info fs.FileInfo) bool {
	f, ok := stream.(interface{ Stat() (fs.FileInfo, error) })
	if !ok {
		return false
	}
	stat, err := f.Stat()
	return err == nil && os.SameFile(stat, info)
}

// keepInputs refuses an output that would replace one of the input files, also
// if one of the two is a link to the other. An input that does not exist is
// left out: other messages report it. - is the standard input.
func keepInputs(inv *Invocation, output string, inputs []string) error {
	out, err := os.Stat(output)
	if output == "" || err != nil || !out.Mode().IsRegular() {
		return nil // nothing there to replace; other problems show when it is opened
	}
	for _, name := range inputs {
		in, err := os.Stat(name)
		if name == "-" && isStream(inv.Stdin, out) || name != "-" && err == nil && os.SameFile(in, out) {
			return usagef("--output is one of the input files, which are never changed; give another one")
		}
	}
	return nil
}

// followLinks returns the path that the symbolic links at path lead to, which
// does not have to exist. isDescriptor says that they lead through an open file
// of a process, as /dev/stdout does.
func followLinks(path string) (target string, isDescriptor bool, err error) {
	if target, err = paths.Abs(path); err != nil {
		return "", false, err
	}
	for range 40 { // as many as Linux follows
		// filepath.Dir and Join would shorten "link/..", which is another folder.
		folder, name := filepath.Split(target)
		folder, err := filepath.EvalSymlinks(folder)
		if err != nil {
			return "", false, err
		}
		target = filepath.Join(folder, name)
		if folder == "/dev/fd" || strings.HasPrefix(folder, "/proc/") {
			return target, true, nil
		}
		link, err := os.Readlink(target)
		if err != nil { // no link, or nothing there
			return target, false, nil
		}
		if !filepath.IsAbs(link) {
			link = folder + string(filepath.Separator) + link
		}
		target = link
	}
	return "", false, errors.New("too many symbolic links")
}

// replaceFile writes a file with mode 0600. It writes a new file and moves it
// into place, so an existing one is either replaced as a whole or unchanged,
// and whoever has the old one open does not see the new content.
func replaceFile(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".rap-*") // has mode 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
