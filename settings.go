package rap

import (
	"errors"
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
}

// readSettings reads the given file, or else those of the repository and of the
// user, both optional.
func readSettings(given string, warn func(string)) (*settings, error) {
	if given != "" {
		s := &settings{places: given}
		return s, s.read(given, false)
	}
	places := []string{repositorySettingsFile()}
	if global := globalSettingsFile(); global != "" {
		places = append(places, global)
	}
	if _, err := os.Stat(oldSettings); err == nil {
		warn(oldSettings + " is not read any more: move it to " + places[0] +
			"; a relative command in it then starts at the folder .rap")
	}
	s := &settings{places: strings.Join(places, " and ")}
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
	s.files, s.configs = append(s.files, file), append(s.configs, config)
	return locateCommands(config, file)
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
	start, err := os.Getwd()
	if err != nil {
		return here
	}
	// Folders above a link are not those of the repository.
	if start, err = filepath.EvalSymlinks(start); err != nil {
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
		command, err := filepath.Abs(filepath.Join(filepath.Dir(file), r.Command))
		if err != nil {
			return err
		}
		r.Command = command
		c.Resolvers[scheme] = r
	}
	return nil
}
