package cli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/cli"
)

// run executes the command in-process. No secret may reach stderr.
func run(args ...string) (code int, stdout, stderr string) {
	GinkgoHelper()
	return runWith(context.Background(), false, args...)
}

func runWith(ctx context.Context, terminal bool, args ...string) (code int, stdout, stderr string) {
	GinkgoHelper()
	var out, errs bytes.Buffer
	code = cli.Run(ctx, cli.Invocation{
		Args: args, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errs, StdoutIsTerminal: terminal,
		IsTerminal: func(*os.File) bool { return false },
	})
	Expect(errs.String()).NotTo(ContainSubstring("s3cret"), "a secret in a message")
	return code, out.String(), errs.String()
}

// succeed runs a command that must end with exit code 0 and say nothing on
// stderr. It returns stdout.
func succeed(args ...string) string {
	GinkgoHelper()
	code, stdout, stderr := run(args...)
	Expect(stderr).To(BeEmpty())
	Expect(code).To(Equal(0))
	return stdout
}

// write puts files into a new folder and makes it the current one for the
// spec. Files that end in .sh can be run.
func write(files map[string]string) {
	GinkgoHelper()
	GinkgoT().Chdir(GinkgoT().TempDir())
	for name, text := range files {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		Expect(os.MkdirAll(filepath.Dir(name), 0o755)).To(Succeed())
		Expect(os.WriteFile(name, []byte(text), mode)).To(Succeed())
	}
}

func read(file string) string {
	GinkgoHelper()
	data, err := os.ReadFile(file)
	Expect(err).NotTo(HaveOccurred())
	return string(data)
}

const (
	policyHead   = "apiVersion: rap/v1\nkind: ResourceAccessPolicy\n"
	bindingHead  = "apiVersion: rap/v1\nkind: PolicyBinding\n"
	bindingsHead = "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n"
	configHead   = "apiVersion: rap/v1\nkind: Config\n"

	telegramPolicy = policyHead + `id: telegram
extends: core.http.token
parameters:
  token: '{{ var "token" }}'
  rules:
    - host: api.telegram.org
      in: [{ path: true }]
`
	telegramBinding = bindingHead + "id: telegram\npolicy: ../policies/telegram.yaml\nparameters:\n  token: env://TELEGRAM_BOT_TOKEN\n"
	envTemplate     = "{{ range .bindings }}{{ .metadata.envName | default (envName .id) }}=stand-in-for-{{ .id }}\n{{ end }}"
)

var _ = Describe("Run", func() {
	It("prints the tool and format versions", func() {
		code, stdout, stderr := run("version")
		Expect(code).To(Equal(0))
		Expect(stderr).To(BeEmpty())
		Expect(stdout).To(HavePrefix("rap "))
		Expect(stdout).To(HaveSuffix("\nformat rap/v1\n"))
	})

	DescribeTable("rejects wrong usage with exit code 2 and a message on stderr only",
		func(args ...string) {
			code, stdout, stderr := run(args...)
			Expect(code).To(Equal(2))
			Expect(stdout).To(BeEmpty())
			Expect(stderr).NotTo(BeEmpty())
		},
		Entry("no command"),
		Entry("unknown command", "nonsense"),
		Entry("unknown flag", "version", "--nonsense"),
		Entry("unexpected argument", "version", "extra"),
		Entry("validate without anything to check", "validate"),
		Entry("show without anything to show", "show"),
		Entry("show with two policies", "show", "./a.yaml", "./b.yaml"),
		Entry("show with a policy and bindings", "show", "./a.yaml", "--bindings", "b"),
		Entry("--set with bindings", "show", "--bindings", "b", "--set", "a=b"),
		Entry("--set without a value", "show", "./a.yaml", "--set", "s3cret"),
		Entry("--set twice for one name", "show", "./a.yaml", "--set", "a=s3cret", "--set", "a=s3cret"),
		Entry("--set twice for a secret that ends with =", "show", "./a.yaml", "--set", "s3cret=", "--set", "s3cret="),
		Entry("--set outside show", "render", "--bindings", "b", "--template", "t", "--set", "a=b"),
		Entry("render without bindings", "render", "--template", "t"),
		Entry("render without a template", "render", "--bindings", "b"),
		Entry("render with an argument", "render", "x", "--bindings", "b", "--template", "t"),
		Entry("render from bindings and a profile", "render", "--bindings", "b", "--profile", "p", "--template", "t"),
		Entry("render from two profiles", "render", "--profile", "p", "--profile", "q", "--template", "t"),
		Entry("seal without bindings", "seal", "-r", "age1x"),
		Entry("seal without a recipient", "seal", "--bindings", "b"),
		Entry("seal with an argument", "seal", "x", "--bindings", "b", "-r", "age1x"),
		Entry("--meta without a value", "seal", "--bindings", "b", "-r", "age1x", "--meta", "s3cret"),
		Entry("--meta twice for one name", "seal", "--bindings", "b", "-r", "age1x", "--meta", "a=s3cret", "--meta", "a=s3cret"),
		Entry("--meta twice for a secret that ends with =", "seal", "--bindings", "b", "-r", "age1x", "--meta", "s3cret=", "--meta", "s3cret="),
		Entry("unseal without a profile", "unseal"),
		Entry("unseal with an argument", "unseal", "x", "--profile", "p"),
		Entry("stdin for two profiles", "unseal", "--profile", "-", "--profile", "-"),
		Entry("--private-key outside unseal", "render", "--profile", "p", "--template", "t", "--private-key", "k"),
		Entry("an empty path, as from an unset shell variable", "render", "--bindings", "b", "--template", "t", "--output", ""),
	)
})
