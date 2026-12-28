package git_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/git"
	"github.com/0xcfff/rap/internal/gittest"
)

const infra = "github.com/acme/infra"

var _ = Describe("Store", func() {
	var (
		ctx    = context.Background()
		server *gittest.Server
		remote *gittest.Repository
		first  string // commit
		cache  string
	)
	BeforeEach(func() {
		server = gittest.NewServer()
		remote = server.Repository(infra)
		first = remote.Commit(map[string]string{"a.yaml": "one", "dir/b.yaml": "b"})
		remote.Git("tag", "v1.0.0")
		cache = filepath.Join(GinkgoT().TempDir(), "cache")
	})
	// open returns a store as a new run of the command has it.
	open := func() *git.Store { return &git.Store{Dir: cache, Env: server.Env()} }
	offline := func() *git.Store { return &git.Store{Dir: cache, Env: server.Env(), Offline: true} }
	entries := func(pattern string) []string {
		GinkgoHelper()
		found, err := filepath.Glob(filepath.Join(cache, pattern))
		Expect(err).NotTo(HaveOccurred())
		return found
	}
	commits := func() []string { GinkgoHelper(); return entries("repositories/*/commits/*") }

	It("gives the same commit for a tag, an annotated tag and the commit's ID", func() {
		remote.Git("tag", "--annotate", "--message", "x", "tools/v1.0.0")
		for _, version := range []string{"v1.0.0", "tools/v1.0.0", first} {
			s := open()
			Expect(s.Commit(ctx, infra, version)).To(Equal(first))
			Expect(s.ReadFile(ctx, infra, first, "dir/b.yaml")).To(Equal([]byte("b")))
		}
		Expect(commits()).To(HaveLen(1))
	})

	It("downloads a commit that no tag or branch names any more", func() {
		remote.Git("tag", "--delete", "v1.0.0")
		remote.Commit(map[string]string{"a.yaml": "two"})
		s := open()
		Expect(s.Commit(ctx, infra, first)).To(Equal(first))
		Expect(s.ReadFile(ctx, infra, first, "a.yaml")).To(Equal([]byte("one")))
	})

	It("works with repositories that use SHA-256", func() {
		r := server.Repository("example.com/sha256")
		Expect(os.RemoveAll(filepath.Join(r.Dir, ".git"))).To(Succeed())
		r.Git("init", "--quiet", "--object-format=sha256")
		commit := r.Commit(map[string]string{"a.yaml": "x"})
		Expect(commit).To(HaveLen(64))
		r.Git("tag", "v1")
		s := open()
		Expect(s.Commit(ctx, "example.com/sha256", "v1")).To(Equal(commit))
		Expect(s.ReadFile(ctx, "example.com/sha256", commit, "a.yaml")).To(Equal([]byte("x")))
	})

	DescribeTable("rejects a version", func(version, reason string) {
		remote.Git("branch", "release/1")
		remote.Git("tag", "other/v3")
		remote.Git("tag", "folder", "HEAD^{tree}")
		_, err := open().Commit(ctx, infra, version)
		Expect(err).To(MatchError(ContainSubstring(reason)))
		Expect(commits()).To(BeEmpty())
	},
		Entry("a branch", "main", "main is a branch of github.com/acme/infra"),
		Entry("a branch with a slash", "release/1", "release/1 is a branch"),
		Entry("a missing tag", "v2.0.0", "github.com/acme/infra has no tag v2.0.0"),
		Entry("the end of a longer tag", "v3", "has no tag v3"),
		Entry("HEAD", "HEAD", "has no tag HEAD"),
		Entry("a full name of a branch", "refs/heads/main", "has no tag"),
		Entry("a tag of something else", "folder", "it is not a commit"),
		Entry("an unknown commit", strings.Repeat("0", 39)+"1", "github.com/acme/infra has no commit 0000"),
		Entry("an option", "--upload-pack=touch x", "not the name of a tag"),
		Entry("an option without a space", "-x", "not the name of a tag"),
		Entry("a pattern", "v*", "not the name of a tag"),
		Entry("a refspec", "v1.0.0:refs/heads/x", "not the name of a tag"),
		Entry("a range", "v1..v2", "not the name of a tag"),
		Entry("a line break", "v1\nx", "not the name of a tag"),
		Entry("nothing", "", "not the name of a tag"),
	)

	It("rejects a short commit ID and asks for the full one", func() {
		_, err := open().Commit(ctx, infra, first[:10])
		Expect(err).To(MatchError(ContainSubstring("full ID of 40")))
	})

	It("rejects the ID of a tag object", func() {
		remote.Git("tag", "--annotate", "--message", "x", "v2")
		_, err := open().Commit(ctx, infra, remote.Git("rev-parse", "v2"))
		Expect(err).To(MatchError(ContainSubstring("not of a commit")))
	})

	Context("with a filled cache", func() {
		BeforeEach(func() {
			_, err := open().Commit(ctx, infra, "v1.0.0")
			Expect(err).NotTo(HaveOccurred())
		})

		It("needs no server", func() {
			Expect(os.RemoveAll(server.Root)).To(Succeed())
			for _, s := range []*git.Store{open(), offline()} {
				Expect(s.Commit(ctx, infra, "v1.0.0")).To(Equal(first))
				Expect(s.Commit(ctx, infra, first)).To(Equal(first))
				Expect(s.ReadFile(ctx, infra, first, "a.yaml")).To(Equal([]byte("one")))
			}
		})

		It("notices a moved tag only when it checks again, and warns", func() {
			second := remote.Commit(map[string]string{"a.yaml": "two"})
			remote.Git("tag", "--force", "v1.0.0")
			Expect(open().Commit(ctx, infra, "v1.0.0")).To(Equal(first))

			var warnings []string
			s := open()
			s.Warn = func(m string) { warnings = append(warnings, m) }
			s.Recheck()
			Expect(s.Commit(ctx, infra, "v1.0.0")).To(Equal(second))
			Expect(warnings).To(ConsistOf(And(ContainSubstring("v1.0.0"), ContainSubstring(first), ContainSubstring(second))))
			Expect(s.Versions()).To(Equal([]git.Version{{Repository: infra, Version: "v1.0.0", Commit: second}}))
			Expect(offline().Commit(ctx, infra, "v1.0.0")).To(Equal(second))
		})

		It("is readable only for its owner", func() {
			info, err := os.Stat(cache)
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o700)))
		})
	})

	It("names what is missing when offline", func() {
		_, err := offline().Commit(ctx, infra, "v1.0.0")
		Expect(err).To(MatchError("github.com/acme/infra@v1.0.0 is not in the cache, and nothing is downloaded offline; fetch it first"))
		Expect(cache).NotTo(BeADirectory())
	})

	It("is not damaged by several runs at once", func() {
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Go(func() {
				s := open()
				commit, err := s.Commit(ctx, infra, "v1.0.0")
				if err == nil {
					_, err = s.ReadFile(ctx, infra, commit, "a.yaml")
				}
				errs[i] = err
			})
		}
		wg.Wait()
		Expect(errs).To(HaveEach(BeNil()))
		Expect(commits()).To(HaveLen(1))
		Expect(entries("tmp/*")).To(BeEmpty())
		Expect(offline().Commit(ctx, infra, "v1.0.0")).To(Equal(first))
	})

	It("does not take an interrupted download for a complete one", func() {
		// A git that has stored a part of the download when it is killed.
		bin := GinkgoT().TempDir()
		started := filepath.Join(bin, "started")
		script := "#!/bin/sh\nfor a; do if [ \"$a\" = fetch ]; then mkdir -p \"$GIT_DIR/objects/pack\"; echo part > \"$GIT_DIR/objects/pack/x.pack\"; touch '" + started + "'; sleep 60; fi; done\nPATH=${PATH#*:} exec git \"$@\"\n"
		Expect(os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755)).To(Succeed())
		path := os.Getenv("PATH")
		GinkgoT().Setenv("PATH", bin+string(filepath.ListSeparator)+path)

		cancelled, cancel := context.WithCancel(ctx)
		go func() {
			defer cancel()
			for range 1000 {
				if _, err := os.Stat(started); err == nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		_, err := open().Commit(cancelled, infra, "v1.0.0")
		Expect(err).To(MatchError(context.Canceled))
		Expect(started).To(BeAnExistingFile())
		Expect(commits()).To(BeEmpty())
		Expect(entries("tmp/*")).To(BeEmpty())

		GinkgoT().Setenv("PATH", path)
		_, err = offline().Commit(ctx, infra, "v1.0.0")
		Expect(err).To(MatchError(ContainSubstring("not in the cache")))
		Expect(open().Commit(ctx, infra, "v1.0.0")).To(Equal(first))
	})

	It("ends a download that takes too long, with all that git has started", func() {
		// In place of a server: git starts it and waits for an answer.
		dir := GinkgoT().TempDir()
		script := "#!/bin/sh\n(echo > \"$1-started\"; sleep 4; echo > \"$1-survived\"; sleep 60) &\nwait\n"
		Expect(os.WriteFile(filepath.Join(dir, "hang.sh"), []byte(script), 0o755)).To(Succeed())
		const timeout = 2 * time.Second
		start := time.Now()
		var wg sync.WaitGroup
		versions := map[string]string{"tag": "v1.0.0", "commit": first} // one waits in ls-remote, the other in fetch
		for name, version := range versions {
			wg.Go(func() {
				defer GinkgoRecover()
				_, err := (&git.Store{Dir: cache, Timeout: timeout, Env: []string{
					"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=1", "GIT_ALLOW_PROTOCOL=ext",
					"GIT_CONFIG_KEY_0=url.ext::" + filepath.Join(dir, "hang.sh") + " " + filepath.Join(dir, name) + " .insteadOf", "GIT_CONFIG_VALUE_0=https://",
				}}).Commit(ctx, infra, version)
				Expect(err).To(MatchError("the download of github.com/acme/infra@" + version + " was stopped, as it took longer than 2s"))
			})
		}
		wg.Wait()
		Expect(time.Since(start)).To(BeNumerically("<", 10*time.Second))
		Expect(commits()).To(BeEmpty())
		Expect(entries("repositories/*/tags/*")).To(BeEmpty())
		Expect(entries("tmp/*")).To(BeEmpty())
		for name := range versions {
			Expect(filepath.Join(dir, name+"-started")).To(BeAnExistingFile())
		}
		Consistently(func() []string {
			survived, _ := filepath.Glob(filepath.Join(dir, "*-survived"))
			return survived
		}).WithTimeout(4*time.Second).WithPolling(50*time.Millisecond).Should(BeEmpty(), "a child has survived")
	})

	It("ignores and later removes what a killed run has left", func() {
		left := filepath.Join(cache, "tmp", "download-1")
		Expect(os.MkdirAll(filepath.Join(left, "objects"), 0o700)).To(Succeed())
		fresh := filepath.Join(cache, "tmp", "download-2")
		Expect(os.MkdirAll(fresh, 0o700)).To(Succeed())
		old := time.Now().Add(-48 * time.Hour)
		Expect(os.Chtimes(left, old, old)).To(Succeed())
		Expect(open().Commit(ctx, infra, "v1.0.0")).To(Equal(first))
		Expect(entries("tmp/*")).To(Equal([]string{fresh}))
	})

	It("says of a cached version without a download, and tells a missing one from a missing server", func() {
		s := open()
		_, ok := s.Cached(infra, "v1.0.0")
		Expect(ok).To(BeFalse())
		Expect(s.Commit(ctx, infra, "v1.0.0")).To(Equal(first))
		for _, version := range []string{"v1.0.0", first} {
			commit, ok := open().Cached(infra, version)
			Expect(ok).To(BeTrue())
			Expect(commit).To(Equal(first))
		}

		var none *git.NoVersionError
		_, err := s.Commit(ctx, infra, "v9")
		Expect(errors.As(err, &none)).To(BeTrue())
		remote.Git("tag", "v9")
		_, err = s.Commit(ctx, infra, "v9")
		Expect(err).To(HaveOccurred(), "asked once in a run")
		s.Recheck()
		Expect(s.Commit(ctx, infra, "v9")).To(Equal(first))
		_, err = s.Commit(ctx, "github.com/acme/gone", "v9")
		Expect(err).To(HaveOccurred())
		Expect(errors.As(err, &none)).To(BeFalse())
	})

	It("lists the files directly in a folder", func() {
		Expect(os.Symlink("b.yaml", filepath.Join(remote.Dir, "dir", "link.yaml"))).To(Succeed())
		Expect(os.Symlink("dir", filepath.Join(remote.Dir, "way"))).To(Succeed())
		commit := remote.Commit(map[string]string{"dir/deep/c.yaml": "c", "dir/a\nb": "odd"})
		s := open()
		Expect(s.Commit(ctx, infra, commit)).To(Equal(commit))
		Expect(s.List(ctx, infra, commit, "dir")).To(ConsistOf("b.yaml", "link.yaml", "a\nb"))
		Expect(s.List(ctx, infra, commit, ".")).To(ConsistOf("a.yaml", "way"))
		Expect(s.ReadFile(ctx, infra, commit, "dir/b.yaml")).To(Equal([]byte("b")))
		_, err := s.ReadFile(ctx, infra, commit, "dir/link.yaml")
		Expect(err).To(MatchError(ContainSubstring("symbolic link")))
		for folder, reason := range map[string]string{
			"no":       "has no folder no in commit " + commit,
			"a.yaml":   "a.yaml in " + infra + " is not a folder",
			"way":      "way in " + infra + " is a symbolic link, which is not followed",
			"way/deep": "way in " + infra + " is a symbolic link, which is not followed",
		} {
			_, err := s.List(ctx, infra, commit, folder)
			Expect(err).To(MatchError(ContainSubstring(reason)))
		}
	})

	Describe("reading files", func() {
		read := func(name string) ([]byte, error) {
			GinkgoHelper()
			s := open()
			commit, err := s.Commit(ctx, infra, "v2")
			Expect(err).NotTo(HaveOccurred())
			return s.ReadFile(ctx, infra, commit, name)
		}

		It("does not follow symbolic links", func() {
			outside := filepath.Join(GinkgoT().TempDir(), "outside")
			Expect(os.WriteFile(outside, []byte("s3cret"), 0o600)).To(Succeed())
			Expect(os.Symlink(outside, filepath.Join(remote.Dir, "file.yaml"))).To(Succeed())
			Expect(os.Symlink(filepath.Dir(outside), filepath.Join(remote.Dir, "folder"))).To(Succeed())
			remote.Commit(nil)
			remote.Git("tag", "v2")
			_, err := read("file.yaml")
			Expect(err).To(MatchError(ContainSubstring("file.yaml in github.com/acme/infra is a symbolic link")))
			_, err = read("folder/outside")
			Expect(err).To(MatchError(ContainSubstring("folder in github.com/acme/infra is a symbolic link")))
		})

		It("ignores filters, hooks, LFS and submodules of the repository", func() {
			mark := filepath.Join(GinkgoT().TempDir(), "ran")
			hook := "#!/bin/sh\ntouch " + mark + "\n"
			remote.Git("update-index", "--add", "--cacheinfo", "160000,"+first+",module")
			remote.Git("commit", "--quiet", "--message", "module")
			for name, text := range map[string]string{
				".gitattributes":              "* filter=evil text eol=crlf ident export-subst\n",
				".gitmodules":                 "[submodule \"module\"]\n\tpath = module\n\turl = ext::touch " + mark + "\n",
				"hooks/post-checkout":         hook,
				"hooks/reference-transaction": hook,
				"a.yaml":                      "line $Id$\n",
				"lfs.yaml":                    "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 1\n",
			} {
				file := filepath.Join(remote.Dir, name)
				Expect(os.MkdirAll(filepath.Dir(file), 0o755)).To(Succeed())
				Expect(os.WriteFile(file, []byte(text), 0o755)).To(Succeed())
				remote.Git("add", name)
			}
			remote.Git("commit", "--quiet", "--message", "x")
			remote.Git("tag", "v2")
			// Also the user's own filters and hooks stay out of it.
			config := filepath.Join(GinkgoT().TempDir(), "config")
			hooks := filepath.Join(GinkgoT().TempDir(), "hooks")
			Expect(os.MkdirAll(hooks, 0o755)).To(Succeed())
			Expect(os.WriteFile(filepath.Join(hooks, "reference-transaction"), []byte(hook), 0o755)).To(Succeed())
			Expect(os.WriteFile(config, []byte("[core]\n\thooksPath = "+hooks+"\n[filter \"evil\"]\n\tsmudge = touch "+mark+"\n[fetch]\n\trecurseSubmodules = true\n"), 0o644)).To(Succeed())
			s := open()
			s.Env = append(s.Env, "GIT_CONFIG_GLOBAL="+config)
			commit, err := s.Commit(ctx, infra, "v2")
			Expect(err).NotTo(HaveOccurred())

			Expect(s.ReadFile(ctx, infra, commit, "a.yaml")).To(Equal([]byte("line $Id$\n")))
			_, err = s.ReadFile(ctx, infra, commit, "lfs.yaml")
			Expect(err).To(MatchError(ContainSubstring("Git LFS")))
			_, err = s.ReadFile(ctx, infra, commit, "module")
			Expect(err).To(MatchError(ContainSubstring("not a file")))
			Expect(mark).NotTo(BeAnExistingFile())
			// Nothing of the repository is on disk as a file.
			Expect(filepath.WalkDir(cache, func(path string, _ fs.DirEntry, err error) error {
				Expect(filepath.Base(path)).NotTo(BeElementOf("a.yaml", ".gitmodules", "post-checkout"))
				return err
			})).To(Succeed())
		})

		It("names a missing file and refuses a folder", func() {
			remote.Git("tag", "v2")
			_, err := read("no.yaml")
			Expect(err).To(MatchError(ContainSubstring("github.com/acme/infra has no file no.yaml in commit " + first)))
			_, err = read("dir")
			Expect(err).To(MatchError(ContainSubstring("not a file")))
			_, err = read("--help")
			Expect(err).To(MatchError(ContainSubstring("has no file --help")))
		})
	})

	Describe("the environment of git", func() {
		// fake puts a git into PATH that runs a script instead.
		fake := func(script string) {
			GinkgoHelper()
			bin := GinkgoT().TempDir()
			Expect(os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\n"+script), 0o755)).To(Succeed())
			GinkgoT().Setenv("PATH", bin+string(filepath.ListSeparator)+os.Getenv("PATH"))
		}
		failure := func(s *git.Store) string {
			GinkgoHelper()
			_, err := s.Commit(ctx, infra, "v1.0.0")
			Expect(err).To(HaveOccurred())
			return err.Error()
		}

		It("allows only https and ssh, asks nothing and points at no other repository", func() {
			GinkgoT().Setenv("GIT_DIR", "/elsewhere")
			GinkgoT().Setenv("GIT_TRACE_CURL", "1")
			GinkgoT().Setenv("GIT_ASKPASS", "/bin/ask")
			GinkgoT().Setenv("SSH_ASKPASS", "/bin/ask")
			fake("env >&2; if (: < /dev/tty) 2>/dev/null; then echo HAS_TERMINAL >&2; fi; exit 1\n")
			message := failure(&git.Store{Dir: cache})
			lines := strings.Split(message, "\n")
			Expect(lines).To(ContainElements("GIT_ALLOW_PROTOCOL=https:ssh", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS_REQUIRE=never"))
			Expect(message).NotTo(Or(ContainSubstring("GIT_TRACE"), ContainSubstring("/elsewhere"), ContainSubstring("/bin/ask"), ContainSubstring("HAS_TERMINAL")))
		})

		It("asks for https", func() {
			fake("echo \"$@\" | tr '/' '|' >&2; exit 1\n")
			Expect(failure(open())).To(ContainSubstring("-- https:||github.com|acme|infra refs|tags|v1.0.0"))
		})

		It("does not run a transport that the user's setup redirects to", func() {
			mark := filepath.Join(GinkgoT().TempDir(), "ran")
			s := &git.Store{Dir: cache, Env: []string{
				"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=url.ext::touch " + mark + " .insteadOf", "GIT_CONFIG_VALUE_0=https://",
			}}
			Expect(failure(s)).To(ContainSubstring("transport 'ext' not allowed"))
			Expect(mark).NotTo(BeAnExistingFile())
		})

		It("never shows a URL or control characters from the error output", func() {
			fake(`printf "fatal: unable to access 'https://user:s3cret@example.com/s3cret/x?t=s3cret': no\n\033[2Jremote: hello\n" >&2; exit 128` + "\n")
			message := failure(open())
			Expect(message).NotTo(Or(ContainSubstring("s3cret"), ContainSubstring("\x1b")))
			Expect(message).To(And(ContainSubstring("unable to access '<url>': no"), ContainSubstring("remote: hello")))
		})

		It("hides credentials that a redirect of the real git holds", func() {
			s := &git.Store{Dir: cache, Env: []string{
				"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=1", "NO_PROXY=*",
				"GIT_CONFIG_KEY_0=url.https://user:s3cret@127.0.0.1:1/.insteadOf", "GIT_CONFIG_VALUE_0=https://",
			}}
			Expect(failure(s)).To(And(ContainSubstring("github.com/acme/infra"), Not(ContainSubstring("s3cret"))))
		})

		It("says that git is missing", func() {
			GinkgoT().Setenv("PATH", GinkgoT().TempDir())
			Expect(failure(&git.Store{Dir: cache})).To(ContainSubstring("git is not installed"))
		})
	})
})
