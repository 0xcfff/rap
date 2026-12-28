package git

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"iter"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Store is the cache together with what one run has read from it. The cache
// may be used by several processes at once.
//
// Below Dir:
//
//	repositories/{name}/commits/{commit}/  a bare repository with this commit only
//	repositories/{name}/tags/{hash}        the commit of a tag
//	tmp/                                   downloads that are not complete
//
// An entry is made in tmp/ and moved to its place when it is complete, and is
// never changed after that. Tags are replaced as whole files.
type Store struct {
	// Dir is the cache folder, an absolute path. It is made when needed. If it
	// is empty, there is no cache and nothing remote can be used.
	Dir string
	// Offline forbids downloads.
	Offline bool
	// Timeout ends a download that takes longer, with everything git has
	// started. Default: 5 minutes.
	Timeout time.Duration
	// Env has more environment variables for git, as NAME=value.
	Env []string
	// Warn is called when a tag has moved. It can be nil.
	Warn func(message string)

	mu       sync.Mutex
	recheck  bool
	versions map[revision]string // to commit
	missing  map[revision]*NoVersionError
	files    map[file][]byte
	objects  map[file]object
}

type revision struct{ repository, version string }

type file struct{ repository, commit, path string }

// object is an entry of a folder in a repository.
type object struct{ mode, id string }

// NoVersionError says that a repository was reached and does not have the tag or
// commit that was asked for. Every other error leaves that open.
type NoVersionError struct{ reason string }

func (e *NoVersionError) Error() string { return e.reason }

func noVersion(format string, args ...any) error {
	return &NoVersionError{fmt.Sprintf(format, args...)}
}

// Version is a version that was used in this run.
type Version struct {
	Repository string
	Version    string // tag or commit ID, as asked for
	Commit     string
}

// Recheck makes the store ask for the commit of every tag again, once per tag.
// Without it, a cached tag is used as it is.
func (s *Store) Recheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recheck, s.versions, s.missing = true, nil, nil
}

// Versions returns the versions used so far, sorted.
func (s *Store) Versions() []Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	var r []Version
	for v, commit := range s.versions {
		r = append(r, Version{v.repository, v.version, commit})
	}
	slices.SortFunc(r, func(a, b Version) int {
		return strings.Compare(a.Repository+"\x00"+a.Version, b.Repository+"\x00"+b.Version)
	})
	return r
}

var (
	fullCommit  = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	hexadecimal = regexp.MustCompile(`^[0-9a-fA-F]{4,64}$`)
	tagName     = regexp.MustCompile(`^[\pL\pN_@+][\pL\pN._@+/=-]*$`)
)

// IsCommit reports whether version is a full commit ID.
func IsCommit(version string) bool { return fullCommit.MatchString(version) }

// CheckVersion reports what cannot be a tag or a commit ID.
func CheckVersion(version string) error {
	if !tagName.MatchString(version) || strings.Contains(version, "..") {
		return errors.New("the version after @ is not the name of a tag or a full commit ID")
	}
	return nil
}

// Commit returns the full commit ID of a version, a tag or a full commit ID,
// and downloads it if it is not in the cache. repository is an address such as
// github.com/acme/infra, already checked by the caller.
func (s *Store) Commit(ctx context.Context, repository, version string) (string, error) {
	if err := CheckVersion(version); err != nil {
		return "", err
	}
	if s.Dir == "" {
		return "", errors.New("there is no folder for the cache: set HOME, or XDG_CACHE_HOME on Linux")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := revision{repository, version}
	if commit, ok := s.versions[key]; ok {
		return commit, nil
	}
	if err, ok := s.missing[key]; ok {
		return "", err
	}
	commit, err := s.find(ctx, repository, version)
	if err != nil {
		if none, ok := errors.AsType[*NoVersionError](err); ok {
			if s.missing == nil {
				s.missing = map[revision]*NoVersionError{}
			}
			s.missing[key] = none
		}
		return "", err
	}
	if s.versions == nil {
		s.versions = map[revision]string{}
	}
	s.versions[key] = commit
	return commit, nil
}

// Cached returns the commit of a version if it is in the cache. It never
// downloads.
func (s *Store) Cached(repository, version string) (commit string, ok bool) {
	if s.Dir == "" || CheckVersion(version) != nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if commit, ok := s.versions[revision{repository, version}]; ok {
		return commit, true
	}
	return s.cached(repository, version)
}

func (s *Store) cached(repository, version string) (commit string, ok bool) {
	commit = version
	if !IsCommit(version) {
		commit = s.readTag(repository, version)
	}
	return commit, commit != "" && exists(s.entry(repository, commit))
}

func (s *Store) find(ctx context.Context, repository, version string) (string, error) {
	cached, isCached := s.cached(repository, version)
	switch {
	case isCached && (s.Offline || !s.recheck || IsCommit(version)):
		return cached, nil
	case s.Offline:
		return "", fmt.Errorf("%s@%s is not in the cache, and nothing is downloaded with --offline; rap fetch downloads it", repository, version)
	}
	commit, err := s.downloadInTime(ctx, repository, version)
	if err != nil {
		return "", err
	}
	if isCached && commit != cached && s.Warn != nil {
		s.Warn(fmt.Sprintf("the tag %s of %s has moved from commit %s to %s", version, repository, cached, commit))
	}
	return commit, nil
}

const defaultTimeout = 5 * time.Minute

func (s *Store) downloadInTime(ctx context.Context, repository, version string) (string, error) {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	limited, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	commit, err := s.download(limited, repository, version)
	if err != nil && limited.Err() != nil && ctx.Err() == nil {
		return "", fmt.Errorf("the download of %s@%s was stopped, as it took longer than %v", repository, version, timeout)
	}
	return commit, err
}

// download gets a version and puts it into the cache.
func (s *Store) download(ctx context.Context, repository, version string) (string, error) {
	tmp := filepath.Join(s.Dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return "", fmt.Errorf("cannot use the cache: %w", err)
	}
	removeOld(tmp)
	dir, err := os.MkdirTemp(tmp, "download-")
	if err != nil {
		return "", fmt.Errorf("cannot use the cache: %w", err)
	}
	defer os.RemoveAll(dir) // nothing is left there after success

	url := "https://" + repository
	source, sample := version, version
	if !IsCommit(version) {
		commit, err := s.findTag(ctx, dir, url, repository, version)
		if err != nil {
			return "", err
		}
		if exists(s.entry(repository, commit)) {
			return commit, s.writeTag(repository, version, commit)
		}
		source, sample = "refs/tags/"+version, commit
	}

	fail := func(err error) (string, error) {
		return "", fmt.Errorf("cannot download %s@%s: %w", repository, version, err)
	}
	init := []string{"init", "--quiet", "--bare", "--template="}
	if len(sample) == 64 {
		init = append(init, "--object-format=sha256")
	}
	if _, err := s.run(ctx, dir, init...); err != nil {
		return fail(err)
	}
	const ref = "refs/rap/version"
	if _, err := s.run(ctx, dir, "fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules",
		"--no-write-fetch-head", "--", url, "+"+source+":"+ref); err != nil {
		// What a server says about an ID that it does not have.
		if IsCommit(version) && strings.Contains(err.Error(), "not our ref") {
			return "", noVersion("%s has no commit %s", repository, version)
		}
		return fail(err)
	}
	out, err := s.run(ctx, dir, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return fail(errors.New("it is not a commit"))
	}
	commit := strings.TrimSpace(string(out))
	if IsCommit(version) && commit != version {
		return fail(errors.New("it is the ID of a tag, not of a commit"))
	}

	entry := s.entry(repository, commit)
	if err := os.MkdirAll(filepath.Dir(entry), 0o700); err != nil {
		return fail(err)
	}
	// Another process may have been faster; its entry has the same content.
	if err := os.Rename(dir, entry); err != nil && !exists(entry) {
		return fail(err)
	}
	if IsCommit(version) {
		return commit, nil
	}
	return commit, s.writeTag(repository, version, commit)
}

// findTag asks the server for the commit of a tag. dir is an empty folder.
func (s *Store) findTag(ctx context.Context, dir, url, repository, tag string) (string, error) {
	tagRef, branchRef := "refs/tags/"+tag, "refs/heads/"+tag
	out, err := s.run(ctx, dir, "ls-remote", "--quiet", "--", url, tagRef, tagRef+"^{}", branchRef)
	if err != nil {
		return "", fmt.Errorf("cannot read the tags of %s: %w", repository, err)
	}
	// The names are patterns for git, which also match the end of longer ones.
	refs := map[string]string{}
	for line := range strings.Lines(string(out)) {
		if id, ref, ok := strings.Cut(strings.TrimSpace(line), "\t"); ok && IsCommit(id) {
			refs[ref] = id
		}
	}
	switch {
	case refs[tagRef+"^{}"] != "": // what an annotated tag points to
		return refs[tagRef+"^{}"], nil
	case refs[tagRef] != "":
		return refs[tagRef], nil
	case refs[branchRef] != "":
		return "", noVersion("%s is a branch of %s: use a tag or a full commit ID, as a branch changes all the time", tag, repository)
	case hexadecimal.MatchString(tag):
		return "", noVersion("%s has no tag %s; a commit needs its full ID of 40 lowercase characters", repository, tag)
	}
	return "", noVersion("%s has no tag %s", repository, tag)
}

// ReadFile reads a file of a commit that Commit has returned. name is a clean
// path inside the repository. Symbolic links are not followed.
func (s *Store) ReadFile(ctx context.Context, repository, commit, name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := file{repository, commit, name}
	if data, ok := s.files[key]; ok {
		return slices.Clone(data), nil
	}
	dir := s.entry(repository, commit)
	o, ok := s.objects[key]
	if !ok {
		var err error
		if o, err = s.lookUp(ctx, dir, commit, name); err != nil {
			return nil, unreadable(dir, err)
		}
	}
	if !o.isFile() {
		return nil, s.isNot(ctx, "file", o, key)
	}
	data, err := s.run(ctx, dir, "cat-file", "blob", o.id)
	if err != nil {
		return nil, unreadable(dir, err)
	}
	if strings.HasPrefix(string(data), "version https://git-lfs.github.com/spec/") {
		return nil, fmt.Errorf("%s in %s is stored with Git LFS, which is not supported", name, repository)
	}
	if s.files == nil {
		s.files = map[file][]byte{}
	}
	s.files[key] = data
	return slices.Clone(data), nil
}

// List returns the names of the files directly in a folder of a commit that
// Commit has returned, in the order of git. folder is a clean path, "." for the
// top. Symbolic links are listed, but ReadFile refuses them. The names are
// somebody else's and can hold any character except "/".
func (s *Store) List(ctx context.Context, repository, commit, folder string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, tree := s.entry(repository, commit), commit
	if folder != "." {
		o, err := s.lookUp(ctx, dir, commit, folder)
		if err != nil {
			return nil, unreadable(dir, err)
		}
		if o.mode != "040000" {
			return nil, s.isNot(ctx, "folder", o, file{repository, commit, folder})
		}
		tree = o.id
	}
	out, err := s.run(ctx, dir, "ls-tree", "-z", "--full-tree", "--", tree)
	if err != nil {
		return nil, unreadable(dir, err)
	}
	var names []string
	for name, o := range entries(out) {
		if strings.Contains(name, "/") || !o.isFile() && !o.isLink() {
			continue // a folder, a submodule, or a name that git itself never writes
		}
		if s.objects == nil {
			s.objects = map[file]object{}
		}
		s.objects[file{repository, commit, path.Join(folder, name)}] = o
		names = append(names, name)
	}
	return names, nil
}

func (o object) isFile() bool { return o.mode == "100644" || o.mode == "100755" || o.mode == "100664" }

func (o object) isLink() bool { return o.mode == "120000" }

func unreadable(dir string, err error) error {
	return fmt.Errorf("cannot read the cache folder %s, delete it to download it again: %w", dir, err)
}

// isNot says why f, for which lookUp has returned o, is not a file or folder.
func (s *Store) isNot(ctx context.Context, kind string, o object, f file) error {
	if o.mode != "" && !o.isLink() {
		return fmt.Errorf("%s in %s is not a %s", f.path, f.repository, kind)
	}
	for name := f.path; name != "."; name = path.Dir(name) {
		if o, err := s.lookUp(ctx, s.entry(f.repository, f.commit), f.commit, name); err == nil && o.isLink() {
			return fmt.Errorf("%s in %s is a symbolic link, which is not followed", name, f.repository)
		}
	}
	return fmt.Errorf("%s has no %s %s in commit %s", f.repository, kind, f.path, f.commit)
}

// lookUp returns what is at a path, the zero value if nothing is.
func (s *Store) lookUp(ctx context.Context, dir, commit, name string) (object, error) {
	out, err := s.run(ctx, dir, "ls-tree", "-z", "--full-tree", "--", commit, name)
	if err != nil {
		return object{}, err
	}
	for found, o := range entries(out) {
		if found == name {
			return o, nil
		}
	}
	return object{}, nil
}

// entries reads the output of ls-tree -z.
func entries(out []byte) iter.Seq2[string, object] {
	return func(yield func(string, object) bool) {
		for entry := range strings.SplitSeq(string(out), "\x00") {
			info, name, _ := strings.Cut(entry, "\t")
			if f := strings.Fields(info); len(f) == 3 && !yield(name, object{f[0], f[2]}) {
				return
			}
		}
	}
}

var notInFileName = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

// repository returns the folder of a repository. The hash keeps names apart
// that differ only in what a file name cannot hold.
func (s *Store) repository(address string) string {
	readable := notInFileName.ReplaceAllString(address, "-")
	readable = readable[:min(len(readable), 80)]
	return filepath.Join(s.Dir, "repositories", readable+"-"+hash(address)[:16])
}

func hash(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }

func (s *Store) entry(repository, commit string) string {
	return filepath.Join(s.repository(repository), "commits", commit)
}

func (s *Store) tagFile(repository, tag string) string {
	return filepath.Join(s.repository(repository), "tags", hash(tag))
}

// readTag returns the cached commit of a tag, or "".
func (s *Store) readTag(repository, tag string) string {
	data, err := os.ReadFile(s.tagFile(repository, tag))
	if err != nil {
		return ""
	}
	commit, name, _ := strings.Cut(strings.TrimSpace(string(data)), " ")
	if name != tag || !IsCommit(commit) {
		return ""
	}
	return commit
}

func (s *Store) writeTag(repository, tag, commit string) error {
	err := func() error {
		target := s.tagFile(repository, tag)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		f, err := os.CreateTemp(filepath.Join(s.Dir, "tmp"), "tag-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.WriteString(commit + " " + tag + "\n") // the name is for people
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		return os.Rename(f.Name(), target)
	}()
	if err != nil {
		return fmt.Errorf("cannot write to the cache: %w", err)
	}
	return nil
}

func exists(dir string) bool {
	info, err := os.Stat(dir)
	return err == nil && info.IsDir()
}

// removeOld removes what interrupted downloads have left. A download that runs
// is younger. It ignores errors: the next one tries again.
func removeOld(tmp string) {
	entries, _ := os.ReadDir(tmp)
	for _, e := range entries {
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
			os.RemoveAll(filepath.Join(tmp, e.Name()))
		}
	}
}
