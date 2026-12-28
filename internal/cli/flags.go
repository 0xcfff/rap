package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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

// readPairs reads the values of a flag that takes name=value, where key is what
// its help calls the name. It is called after parsing, as the errors of package
// flag quote the values. Its own do not, and leave out the name too: that can be
// a secret in the wrong place.
func readPairs(flag, key string, entries []string) (map[string]string, error) {
	r := map[string]string{}
	for _, entry := range entries {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			return nil, usagef("%s needs %s=value", flag, key)
		}
		if _, ok := r[name]; ok {
			return nil, usagef("%s is given twice for the same %s", flag, key)
		}
		r[name] = value
	}
	return r, nil
}

// cacheVariable is the environment variable for the cache folder.
const cacheVariable = "RAP_CACHE_DIR"

// input holds the flags that several commands share.
type input struct {
	bindings files
	config   file
	cacheDir file
	offline  bool
}

func (in *input) addTo(fs *flag.FlagSet) {
	fs.Var(&in.bindings, "bindings", "`path` of a file or folder with bindings, not recursive; can be repeated")
	fs.Var(&in.config, "config", "settings `file`, used alone (default: .rap/config.yaml of the Git repository and rap/config.yaml in the folder for settings, such as ~/.config, as far as they exist)")
	fs.Var(&in.cacheDir, "cache-dir", "`folder` for downloads (default: "+cacheVariable+", then cacheDir of your own settings, then rap in the user cache folder)")
	fs.BoolVar(&in.offline, "offline", false, "use only the cache and download nothing")
}

// files returns the files with bindings, those in folders included.
func (in *input) files() []string {
	var names []string
	for _, path := range in.bindings {
		names = append(names, path)
		entries, _ := os.ReadDir(path) // none for a file; reading it later reports other problems
		for _, e := range entries {
			if ext := filepath.Ext(e.Name()); ext == ".yaml" || ext == ".yml" {
				names = append(names, filepath.Join(path, e.Name()))
			}
		}
	}
	return names
}

// load reads the bindings.
func (in *input) load(engine *rap.Engine) ([]rap.Binding, error) {
	return engine.LoadBindings(in.bindings)
}

// engine returns the engine for a command. Its warnings go to stderr.
func (in *input) engine(inv *Invocation, command string) (*rap.Engine, error) {
	cache := string(in.cacheDir)
	if cache == "" {
		// A relative one would be another folder in each repository, which could
		// bring a cache with false policies.
		if cache = os.Getenv(cacheVariable); cache != "" && !filepath.IsAbs(cache) {
			return nil, usagef("%s must be an absolute path", cacheVariable)
		}
	}
	return rap.New(rap.Options{
		ConfigFile: string(in.config),
		CacheDir:   cache,
		Offline:    in.offline,
		Warn:       func(message string) { warn(inv, command, message) },
	})
}

func warn(inv *Invocation, command, message string) {
	fmt.Fprintf(inv.Stderr, "rap %s: warning: %s\n", command, message)
}
