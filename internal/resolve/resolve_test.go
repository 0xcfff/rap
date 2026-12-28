package resolve_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/resolve"
)

func env(vars map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}
}

func write(path, content string) {
	GinkgoHelper()
	Expect(os.MkdirAll(filepath.Dir(path), 0o700)).To(Succeed())
	Expect(os.WriteFile(path, []byte(content), 0o600)).To(Succeed())
}

// expectError checks that err has all parts and does not have the secret.
func expectError(err error, secret string, parts ...string) {
	GinkgoHelper()
	Expect(err).To(HaveOccurred())
	for _, part := range parts {
		Expect(err.Error()).To(ContainSubstring(part))
	}
	if secret != "" {
		Expect(err.Error()).NotTo(ContainSubstring(secret), "the error contains the secret")
	}
}

var _ = Describe("Registry", func() {
	DescribeTable("names the scheme of what may be a mistyped pointer",
		func(value, want string) {
			r := resolve.New(map[string]document.ExternalResolver{"kpx": {Command: "resolve-kpx"}}, nil, nil)
			Expect(r.UnknownScheme(value)).To(Equal(want))
		},
		EntryDescription("%q: %q"),
		Entry(nil, "evn://TOKEN", "evn"),
		Entry(nil, "ENV://TOKEN", "ENV"),
		Entry(nil, "Kpx://x", "Kpx"),
		Entry(nil, "HTTPS://example.com", ""),
		Entry(nil, "sops://secrets.yaml", "sops"),
		Entry(nil, "my+store://x", "my+store"),
		Entry(nil, "env://TOKEN", ""),
		Entry(nil, "kpx://x", ""),
		Entry(nil, "https://example.com", ""),
		Entry(nil, "postgres://user:pw@host/db", ""),
		Entry(nil, "postgresql+psycopg://user:pw@host/db", ""),
		Entry(nil, "mongodb+srv://user:pw@host/db", ""),
		Entry(nil, "ssh://git@example.com", ""),
		Entry(nil, "see evn://TOKEN", ""),
		Entry(nil, "made-up", ""),
	)

	DescribeTable("recognizes a pointer by its scheme",
		func(value string, want bool) {
			r := resolve.New(map[string]document.ExternalResolver{"kpx": {Command: "resolve-kpx"}}, nil, nil)
			Expect(r.IsPointer(value)).To(Equal(want))
		},
		EntryDescription("%q: %v"),
		Entry(nil, "env://TOKEN", true),
		Entry(nil, "file://token.txt", true),
		Entry(nil, "file:///run/token", true),
		Entry(nil, "kpx://Entry/Password", true),
		Entry(nil, "https://example.com", false),
		Entry(nil, "sops://secrets.yaml", false),
		Entry(nil, "env:TOKEN", false),
		Entry(nil, "env", false),
		Entry(nil, "ENV://TOKEN", false),
		Entry(nil, " env://TOKEN", false),
		Entry(nil, "see env://TOKEN", false),
		Entry(nil, "://x", false),
		Entry(nil, "", false),
		Entry(nil, "https://x/?u=env://TOK", false),
	)

	It("does not quote a literal, which may be a secret", func() {
		_, err := resolve.New(nil, nil, nil).Read(context.Background(), "s3cret", "b.yaml")
		expectError(err, "s3cret", "not a pointer")
	})

	Describe("env://", func() {
		vars := env(map[string]string{"TOKEN": "s3cret\n", "EMPTY": ""})

		It("takes a variable as it is, line break included", func() {
			Expect(resolve.New(nil, nil, vars).Read(context.Background(), "env://TOKEN", "b.yaml")).To(Equal("s3cret\n"))
		})

		It("takes an empty variable as an empty value", func() {
			Expect(resolve.New(nil, nil, vars).Read(context.Background(), "env://EMPTY", "b.yaml")).To(BeEmpty())
		})

		DescribeTable("refuses a variable that is",
			func(pointer, reason string) {
				_, err := resolve.New(nil, nil, vars).Read(context.Background(), pointer, "b.yaml")
				expectError(err, "", pointer, reason)
			},
			Entry("missing", "env://MISSING", "not set"),
			Entry("not named", "env://", "no variable name"),
		)

		It("reads the environment of the process by default", func() {
			GinkgoT().Setenv("RAP_TEST_TOKEN", "s3cret")
			Expect(resolve.New(nil, nil, nil).Read(context.Background(), "env://RAP_TEST_TOKEN", "b.yaml")).To(Equal("s3cret"))
		})
	})

	Describe("file://", func() {
		Context("with a binding in a folder", func() {
			var dir, binding string

			// inDir puts the folder of this spec into a table value.
			inDir := func(s string) string { return strings.ReplaceAll(s, "{dir}", dir) }

			BeforeEach(func() {
				dir = GinkgoT().TempDir()
				binding = filepath.Join(dir, "bindings", "b.yaml")
				write(filepath.Join(dir, "bindings", "token"), "near\n")
				write(filepath.Join(dir, "token"), "above\n\n")
				write(filepath.Join(dir, "a b&c%20"), "odd name")
				write(filepath.Join(dir, "crlf"), "windows\r\n")
				write(filepath.Join(dir, "empty"), "")
				write(filepath.Join(dir, "blank"), "\n")
			})

			DescribeTable("reads",
				func(pointer, want string) {
					Expect(resolve.New(nil, nil, nil).Read(context.Background(), inDir(pointer), binding)).To(Equal(want))
				},
				Entry("a file next to the binding", "file://token", "near"),
				Entry("a path that starts with a dot", "file://./token", "near"),
				Entry("a file above, without one line break", "file://../token", "above\n"),
				Entry("an absolute path", "file://{dir}/token", "above\n"),
				Entry("an odd name as it is", "file://{dir}/a b&c%20", "odd name"),
				Entry("an empty file", "file://../empty", ""),
				Entry("a file with only a line break", "file://../blank", ""),
				Entry("a file with a Windows line break", "file://{dir}/crlf", "windows"),
			)

			DescribeTable("refuses",
				func(pointer, reason string) {
					_, err := resolve.New(nil, nil, nil).Read(context.Background(), pointer, binding)
					expectError(err, "", pointer, inDir(reason))
				},
				Entry("a missing file", "file://missing", filepath.Join("{dir}", "bindings", "missing")),
				Entry("a folder", "file://..", "directory"),
				Entry("an empty path", "file://", "no path"),
			)
		})

		It("tells equal relative pointers in two folders apart", func() {
			dir := GinkgoT().TempDir()
			r := resolve.New(nil, nil, nil)
			for _, name := range []string{"one", "two"} {
				write(filepath.Join(dir, name, "token"), name)
				Expect(r.Read(context.Background(), "file://token", filepath.Join(dir, name, "b.yaml"))).To(Equal(name))
			}
		})

		It("reads a file once", func() {
			path := filepath.Join(GinkgoT().TempDir(), "token")
			r := resolve.New(nil, nil, nil)
			for _, content := range []string{"first", "second"} {
				write(path, content)
				Expect(r.Read(context.Background(), "file://token", path)).To(Equal("first"))
			}
		})
	})

	DescribeTable("does not let an external resolver replace",
		func(pointer, want string) {
			path := filepath.Join(GinkgoT().TempDir(), "token")
			write(path, "from file")
			other := document.ExternalResolver{Command: "/nonexistent/other"}
			r := resolve.New(map[string]document.ExternalResolver{"env": other, "file": other}, nil, env(map[string]string{"A": "from env"}))
			Expect(r.Read(context.Background(), strings.ReplaceAll(pointer, "{path}", path), "b.yaml")).To(Equal(want))
		},
		Entry("env", "env://A", "from env"),
		Entry("file", "file://{path}", "from file"),
	)
})
