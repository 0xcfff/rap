package rap

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/paths"
	"github.com/0xcfff/rap/internal/source"
)

const (
	// repositorySettings is the settings file of a repository, in its root.
	repositorySettings = ".rap/config.yaml"
	// globalSettings is the user's own, in the folder for settings.
	globalSettings = "rap/config.yaml"
	// oldSettings was read from the current folder before there were the others.
	oldSettings = "rap.yaml"
)

// settings are the settings files of a run.
type settings struct {
	files   []string           // those that exist
	configs []*document.Config // of files; for the same name the first one counts
	// places says for messages where settings are looked for.
	places string
	lookup []lookupPath
	// cacheDir is that of the user's own settings, or empty.
	cacheDir string
}

// lookupPath is a folder with policies.
type lookupPath struct {
	path     string // absolute, as the current folder can change
	relative bool   // it was given so, and messages show it so
}

// shown returns the path for messages.
func (p lookupPath) shown() string {
	if p.relative {
		if path, err := paths.Rel(p.path); err == nil {
			return path
		}
	}
	return p.path
}

// readSettings reads the options, which come first, and then the given file, or
// else those of the repository and of the user, both optional.
func readSettings(o Options, warn func(string)) (*settings, error) {
	config, err := o.config()
	if err != nil {
		return nil, err
	}
	s := &settings{configs: []*document.Config{config}}
	if err := s.addLookup(config, ""); err != nil {
		return nil, err
	}
	inCode := ""
	if len(o.Sources)+len(o.Resolvers) > 0 {
		inCode = optionsName + ", "
	}
	switch {
	case o.NoConfig:
		s.places = optionsName + " only"
		return s, nil
	case o.ConfigFile != "":
		s.places = inCode + o.ConfigFile
		return s, s.read(o.ConfigFile, false)
	}
	places := []string{repositorySettingsFile()}
	if global := globalSettingsFile(); global != "" {
		places = append(places, global)
	}
	if _, err := os.Stat(oldSettings); err == nil {
		warn(oldSettings + " is not read any more: move it to " + places[0] +
			"; a relative command in it then starts at the folder .rap")
	}
	s.places = inCode + strings.Join(places, " and ")
	var errs []error
	for _, file := range places {
		errs = append(errs, s.read(file, true))
	}
	return s, errors.Join(errs...)
}

func (s *settings) read(file string, optional bool) error {
	data, err := os.ReadFile(file)
	// ENOTDIR: a home folder such as /dev/null, as services have it.
	if optional && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)) {
		return nil
	}
	if err != nil {
		return diag.FileError(file, err)
	}
	config, err := document.ReadConfig(file, data)
	if err != nil {
		return err
	}
	if config.CacheDir != "" {
		// A repository could bring a cache with false policies and name it.
		global := globalSettingsFile()
		if global == "" || file != global && !sameFile(file, global) {
			return config.Source.Errorf("cacheDir", "is possible only in your own settings file, not in one that can be part of a repository; use Options.CacheDir")
		}
		s.cacheDir = config.CacheDir
	}
	s.files, s.configs = append(s.files, file), append(s.configs, config)
	return errors.Join(locateCommands(config, file), s.addLookup(config, filepath.Dir(file)))
}

// addLookup adds the lookup paths of a file. A relative one starts at the folder
// of the file, as a command does. Unlike paths.Abs this cleans the path: in a
// settings file "link/.." is taken as text and means the folder that holds the
// link, for commands too. That is on purpose, and paths.Rel shows it so.
func (s *settings) addLookup(c *document.Config, folder string) error {
	for _, p := range c.LookupPaths {
		relative := !filepath.IsAbs(p)
		if relative {
			p = filepath.Join(folder, p)
		}
		abs, err := paths.Abs(filepath.Clean(p))
		if err != nil {
			return err
		}
		s.lookup = append(s.lookup, lookupPath{abs, relative})
	}
	return nil
}

const optionsName = "Options"

// config checks the options and returns those that a settings file can have too.
func (o Options) config() (*document.Config, error) {
	src := diag.Source{File: optionsName, InCode: true}
	c := &document.Config{Source: src, LookupPaths: o.LookupPaths, Sources: map[string]document.Source{}}
	var errs []error
	fail := func(field, format string, args ...any) { errs = append(errs, src.Errorf(field, format, args...)) }
	if o.NoConfig && o.ConfigFile != "" {
		fail("NoConfig", "cannot be used together with ConfigFile")
	}
	for i, p := range o.LookupPaths {
		if p == "" {
			fail(fmt.Sprintf("LookupPaths[%d]", i), "must not be empty")
		}
	}
	for _, prefix := range slices.Sorted(maps.Keys(o.Sources)) {
		s := o.Sources[prefix]
		if err := document.CheckPrefix(prefix); err != nil {
			errs = append(errs, src.NameErrorf("Sources", prefix, "%v", err))
			continue
		}
		err := source.CheckAddress(s.Address)
		if prefix == document.Std {
			if err = nil; s.Address != "" {
				err = document.ErrStdAddress
			}
		}
		if err != nil {
			fail(diag.Join("Sources", prefix)+".Address", "%v", err)
		}
		if err := source.CheckVersion(prefix, s.Version); err != nil {
			fail(diag.Join("Sources", prefix)+".Version", "%v", err)
		}
		c.Sources[prefix] = document.Source{Address: s.Address, Version: s.Version}
	}
	for _, scheme := range slices.Sorted(maps.Keys(o.Resolvers)) {
		if err := document.CheckScheme(scheme); err != nil {
			errs = append(errs, src.NameErrorf("Resolvers", scheme, "%v", err))
		} else if o.Resolvers[scheme] == nil {
			fail(diag.Join("Resolvers", scheme), "must not be nil")
		}
	}
	if o.DownloadTimeout < 0 {
		fail("DownloadTimeout", "must not be negative")
	}
	for i, v := range o.GitEnv {
		if name, _, ok := strings.Cut(v, "="); !ok || name == "" {
			fail(fmt.Sprintf("GitEnv[%d]", i), "must have the form NAME=value")
		}
	}
	return c, errors.Join(errs...)
}

// resolvers returns those of all files.
func (s *settings) resolvers() map[string]document.ExternalResolver {
	r := map[string]document.ExternalResolver{}
	for _, c := range slices.Backward(s.configs) {
		maps.Copy(r, c.Resolvers)
	}
	return r
}

// repositorySettingsFile returns the settings file in the nearest folder .rap,
// from the current folder up to the root of its Git repository. Without such a
// folder it is the one that the root would have. Outside a repository only the
// current folder counts: those above it can belong to anybody.
//
// The path is relative to the current folder, as in other messages.
func repositorySettingsFile() string {
	here := filepath.FromSlash(repositorySettings)
	// Folders above a link are not those of the repository.
	start, err := paths.Here()
	if err != nil {
		return here
	}
	nearest := ""
	for dir := start; ; dir = filepath.Dir(dir) {
		file := filepath.Join(dir, here)
		if info, err := os.Stat(filepath.Dir(file)); err == nil && info.IsDir() && nearest == "" {
			nearest = file
		}
		// In a work tree or submodule .git is a file.
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			if nearest == "" {
				nearest = file
			}
			if relative, err := filepath.Rel(start, nearest); err == nil {
				return relative
			}
			return nearest
		}
		if dir == filepath.Dir(dir) {
			return here
		}
	}
}

// globalSettingsFile returns the user's own settings file, or "" if there is no
// home folder. It is in the same place on macOS as on Linux, as for most
// programs of the command line.
func globalSettingsFile() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	switch {
	case runtime.GOOS == "windows":
		var err error
		if dir, err = os.UserConfigDir(); err != nil {
			return ""
		}
	case !filepath.IsAbs(dir): // not set; a relative one has to be ignored
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, filepath.FromSlash(globalSettings))
}

// locateCommands makes relative commands that contain a path separator start at
// the folder of the settings file. The result is absolute, as "./x" joined with
// "." would become a bare name, which is looked up in PATH.
func locateCommands(c *document.Config, file string) error {
	for scheme, r := range c.Resolvers {
		if filepath.IsAbs(r.Command) || !strings.ContainsFunc(r.Command, func(c rune) bool { return c == '/' || c == filepath.Separator }) {
			continue
		}
		command, err := paths.Abs(filepath.Join(filepath.Dir(file), r.Command))
		if err != nil {
			return err
		}
		r.Command = command
		c.Resolvers[scheme] = r
	}
	return nil
}
