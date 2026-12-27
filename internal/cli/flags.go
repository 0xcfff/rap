package cli

import (
	"errors"
	"flag"
	"fmt"

	"github.com/0xcfff/rap"
)

// file is a flag with a path. An empty one is refused: it comes from a shell
// variable that is not set, and must not look as if the flag was left out.
type file string

func (f *file) String() string { return string(*f) }

func (f *file) Set(s string) error {
	if s == "" {
		return errors.New("must not be empty")
	}
	*f = file(s)
	return nil
}

// files is a flag with a path that can be repeated.
type files []string

func (f *files) String() string { return "" }

func (f *files) Set(s string) error {
	var one file
	if err := one.Set(s); err != nil {
		return err
	}
	*f = append(*f, s)
	return nil
}

// input holds the flags that several commands share.
type input struct {
	bindings files
	config   file
	profile  file
}

func (in *input) addTo(fs *flag.FlagSet) {
	fs.Var(&in.bindings, "bindings", "`path` of a file or folder with bindings, not recursive; can be repeated")
	fs.Var(&in.config, "config", "settings `file` (default "+rap.DefaultConfigFile+" in the current folder, if it exists)")
	// Nothing is downloaded yet, so every run is one with --offline.
	fs.Bool("offline", false, "use only the cache; has no effect yet, as nothing is downloaded")
}

func (in *input) addProfileTo(fs *flag.FlagSet) {
	fs.Var(&in.profile, "profile", "profile `file`; not supported yet")
}

// engine returns the engine for a command. Its warnings go to stderr.
func (in *input) engine(inv *Invocation, command string) (*rap.Engine, error) {
	if in.profile != "" {
		return nil, errors.New("--profile: profiles are not supported yet")
	}
	return rap.New(rap.Options{
		ConfigFile: string(in.config),
		Warn: func(message string) {
			fmt.Fprintf(inv.Stderr, "rap %s: warning: %s\n", command, message)
		},
	})
}
