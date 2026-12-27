// Package gittest makes temporary Git repositories for specs and redirects
// https:// addresses to them, without network and without the user's git
// configuration.
package gittest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// Server stands for all Git servers: https://{address} is the repository in
// the folder {address} below Root.
type Server struct{ Root string }

// NewServer returns an empty server that lasts as long as the spec.
func NewServer() *Server { return &Server{Root: GinkgoT().TempDir()} }

// Env returns the variables that make git use the server, and nothing else.
func (s *Server) Env() []string {
	return append(isolated(),
		"GIT_ALLOW_PROTOCOL=file",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=url.file://"+s.Root+"/.insteadOf",
		"GIT_CONFIG_VALUE_0=https://",
	)
}

// Setenv puts Env into the environment of the process for the spec, and makes
// the user cache folder an empty one.
func (s *Server) Setenv() {
	for _, v := range s.Env() {
		name, value, _ := strings.Cut(v, "=")
		GinkgoT().Setenv(name, value)
	}
	home := GinkgoT().TempDir()
	GinkgoT().Setenv("HOME", home)
	GinkgoT().Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
}

func isolated() []string {
	return []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1"}
}

// Repository is a repository with a work tree.
type Repository struct {
	Dir      string
	workTree string
}

// Repository makes an empty repository at an address such as
// github.com/acme/infra. Its branch is main.
func (s *Server) Repository(address string) *Repository {
	GinkgoHelper()
	dir := filepath.Join(s.Root, filepath.FromSlash(address))
	Expect(os.MkdirAll(dir, 0o755)).To(Succeed())
	r := &Repository{Dir: dir, workTree: dir}
	r.Git("init", "--quiet", "--template=")
	r.Git("symbolic-ref", "HEAD", "refs/heads/main")
	return r
}

// Git runs git in the repository and returns its output without the last line
// break.
func (r *Repository) Git(args ...string) string {
	GinkgoHelper()
	cmd := exec.Command("git", args...)
	cmd.Dir = r.workTree
	cmd.Env = append(os.Environ(), isolated()...)
	cmd.Env = append(cmd.Env,
		"GIT_DIR="+filepath.Join(r.Dir, ".git"), "GIT_WORK_TREE="+r.workTree, "GIT_CONFIG_COUNT=0",
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com")
	out, err := cmd.CombinedOutput()
	Expect(err).NotTo(HaveOccurred(), "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

// Commit writes files, commits everything and returns the commit ID.
func (r *Repository) Commit(files map[string]string) string {
	GinkgoHelper()
	for name, text := range files {
		file := filepath.Join(r.Dir, filepath.FromSlash(name))
		Expect(os.MkdirAll(filepath.Dir(file), 0o755)).To(Succeed())
		Expect(os.WriteFile(file, []byte(text), 0o644)).To(Succeed())
	}
	return r.commitAll()
}

// CommitTree commits the files in dir, without those that .gitignore names,
// and returns the commit ID.
func (r *Repository) CommitTree(dir string) string {
	GinkgoHelper()
	abs, err := filepath.Abs(dir)
	Expect(err).NotTo(HaveOccurred())
	return (&Repository{Dir: r.Dir, workTree: abs}).commitAll()
}

func (r *Repository) commitAll() string {
	GinkgoHelper()
	r.Git("add", "--all")
	r.Git("commit", "--quiet", "--allow-empty", "--message", "test")
	return r.Git("rev-parse", "HEAD")
}
