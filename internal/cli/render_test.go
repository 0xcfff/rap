package cli_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/cli"
)

const secretsTemplate = "{{ range .bindings }}{{ .id }}={{ .secrets.token }}\n{{ end }}"

func mode(file string) os.FileMode {
	GinkgoHelper()
	info, err := os.Stat(file)
	Expect(err).NotTo(HaveOccurred())
	return info.Mode().Perm()
}

var _ = Describe("render", func() {
	telegram := func() {
		GinkgoHelper()
		write(map[string]string{
			"policies/telegram.yaml": telegramPolicy,
			"agent1/telegram.yaml":   telegramBinding,
			"agent.env.tmpl":         envTemplate,
			"secrets.tmpl":           secretsTemplate,
			"broken.tmpl":            "{{ range .bindings }}{{ .secrets.token }}{{ .nothing }}{{ end }}",
		})
		GinkgoT().Setenv("TELEGRAM_BOT_TOKEN", "s3cret-value")
	}

	It("writes the environment file of the spec, first with made-up secrets", func() {
		telegram()
		const want = "TELEGRAM=stand-in-for-telegram\n"
		Expect(succeed("render", "--bindings", "agent1/", "--template", "./agent.env.tmpl", "--fake-secrets")).To(Equal(want))
		Expect(succeed("render", "--bindings", "agent1/", "--template", "./agent.env.tmpl", "--output", "agent1.env")).To(BeEmpty())
		Expect(read("agent1.env")).To(Equal(want))
	})

	It("writes real secrets to a pipe", func() {
		telegram()
		Expect(succeed("render", "--bindings", "agent1", "--template", "secrets.tmpl")).To(Equal("telegram=s3cret-value\n"))
	})

	It("gives templates the values of files and of core.render.secrets, the later file first", func() {
		write(map[string]string{
			"b.yaml":  bindingHead + "id: extra\npolicy: core.render.secrets\nparameters: { key: env://KEY }\n",
			"v1.yaml": "region: eu\nsize: 1\n",
			"v2.yaml": "size: 2\n",
			"t.tmpl":  "{{ .values.key }} {{ .values.region }} {{ .values.size }}",
		})
		GinkgoT().Setenv("KEY", "s3cret-value")
		Expect(succeed("render", "--bindings", "b.yaml", "--values", "v1.yaml", "--values", "v2.yaml", "--template", "t.tmpl")).
			To(Equal("s3cret-value eu 2"))
	})

	It("takes an empty value as a value, all the way to the file", func() {
		write(map[string]string{
			".rap/config.yaml": configHead + "resolvers: { x: { command: ../quiet.sh } }\n",
			"quiet.sh":         "#!/bin/sh\n",
			"empty.txt":        "",
			"b.yaml": bindingsHead +
				"  - { id: env, policy: core.http.bearer, parameters: { token: env://EMPTY, hosts: [a.example.com], prefix: env://EMPTY } }\n" +
				"  - { id: file, policy: core.http.bearer, parameters: { token: file://empty.txt, hosts: [a.example.com] } }\n" +
				"  - { id: command, policy: core.http.bearer, parameters: { token: x://a, hosts: [a.example.com] } }\n" +
				"  - { id: extra, policy: core.render.secrets, parameters: { key: env://EMPTY } }\n",
			"t.tmpl": "{{ range .bindings }}{{ .id }}={{ .secrets.token }}{{ .secrets.token | quote }}\n{{ end }}key={{ .values.key }};",
		})
		GinkgoT().Setenv("EMPTY", "")
		Expect(succeed("render", "--bindings", "b.yaml", "--template", "t.tmpl", "--output", "out")).To(BeEmpty())
		Expect(read("out")).To(Equal("env=\"\"\nfile=\"\"\ncommand=\"\"\nkey=;"))
	})

	Context("on a terminal", func() {
		It("refuses to print secrets and reads none", func() {
			telegram()
			Expect(os.Unsetenv("TELEGRAM_BOT_TOKEN")).To(Succeed()) // reading it would be another error
			code, stdout, stderr := runWith(context.Background(), true, "render", "--bindings", "agent1", "--template", "secrets.tmpl")
			Expect(code).To(Equal(2))
			Expect(stdout).To(BeEmpty())
			Expect(stderr).To(And(ContainSubstring("terminal"), ContainSubstring("--output")))
		})

		It("writes to --output", func() {
			telegram()
			code, _, _ := runWith(context.Background(), true, "render", "--bindings", "agent1", "--template", "secrets.tmpl", "--output", "out")
			Expect(code).To(Equal(0))
			Expect(read("out")).To(Equal("telegram=s3cret-value\n"))
		})

		It("prints made-up secrets", func() {
			telegram()
			code, stdout, _ := runWith(context.Background(), true, "render", "--bindings", "agent1", "--template", "secrets.tmpl", "--fake-secrets")
			Expect(code).To(Equal(0))
			Expect(stdout).To(Equal("telegram=fake-telegram-token\n"))
		})
	})

	It("writes to the folder that a path means, also through links", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: extra\npolicy: core.render.secrets\n", "t.tmpl": "new", "real/sub/x": "", "else/x": "", "real/out": "old", "else/out": "other"})
		here, err := os.Getwd()
		Expect(err).NotTo(HaveOccurred())
		Expect(os.Symlink("../real/sub", "else/link")).To(Succeed())
		args := []string{"render", "--bindings", here + "/b.yaml", "--template", here + "/t.tmpl", "--output"}
		succeed(append(args, "else/link/../out")...)
		Expect([]string{read("real/out"), read("else/out")}).To(Equal([]string{"new", "other"}))

		Expect(os.WriteFile("real/out", []byte("old"), 0o600)).To(Succeed())
		GinkgoT().Chdir(filepath.Join(here, "else", "link"))
		GinkgoT().Setenv("PWD", filepath.Join(here, "else", "link")) // as a shell does
		succeed(append(args, "../out")...)
		Expect([]string{read(here + "/real/out"), read(here + "/else/out")}).To(Equal([]string{"new", "other"}))
	})

	Context("with --output", func() {
		render := func(template string) (int, string) {
			GinkgoHelper()
			code, stdout, stderr := run("render", "--bindings", "agent1", "--template", template, "--output", "out")
			Expect(stdout).To(BeEmpty())
			return code, stderr
		}

		It("creates a file that only its owner can read", func() {
			telegram()
			code, _ := render("secrets.tmpl")
			Expect(code).To(Equal(0))
			Expect(mode("out")).To(Equal(os.FileMode(0o600)))
		})

		It("takes the wider mode of an existing file away", func() {
			telegram()
			Expect(os.WriteFile("out", []byte("old"), 0o644)).To(Succeed())
			code, _ := render("secrets.tmpl")
			Expect(code).To(Equal(0))
			Expect(read("out")).To(Equal("telegram=s3cret-value\n"))
			Expect(mode("out")).To(Equal(os.FileMode(0o600)))
		})

		It("leaves an existing file and its folder unchanged if the run fails", func() {
			telegram()
			Expect(os.WriteFile("out", []byte("old"), 0o644)).To(Succeed())
			before, err := os.ReadDir(".")
			Expect(err).NotTo(HaveOccurred())
			code, stderr := render("broken.tmpl")
			Expect(code).To(Equal(1))
			Expect(stderr).To(ContainSubstring("broken.tmpl:1: "))
			Expect(read("out")).To(Equal("old"))
			Expect(mode("out")).To(Equal(os.FileMode(0o644)))
			after, err := os.ReadDir(".")
			Expect(err).NotTo(HaveOccurred())
			Expect(after).To(HaveLen(len(before)))
		})

		It("writes to the target of a symbolic link", func() {
			telegram()
			Expect(os.WriteFile("target", []byte("old"), 0o644)).To(Succeed())
			Expect(os.Symlink("target", "out")).To(Succeed())
			code, _ := render("secrets.tmpl")
			Expect(code).To(Equal(0))
			Expect(read("target")).To(Equal("telegram=s3cret-value\n"))
			Expect(mode("target")).To(Equal(os.FileMode(0o600)))
			link, err := os.Readlink("out")
			Expect(err).NotTo(HaveOccurred())
			Expect(link).To(Equal("target"))
		})

		It("writes to what is not a regular file without replacing it", func() {
			telegram()
			succeed("render", "--bindings", "agent1", "--template", "secrets.tmpl", "--output", os.DevNull)
			info, err := os.Stat(os.DevNull)
			Expect(err).NotTo(HaveOccurred())
			Expect(info.Mode() & os.ModeDevice).NotTo(BeZero())
		})

		It("creates the target of a symbolic link that does not exist yet", func() {
			telegram()
			Expect(os.Mkdir("real", 0o755)).To(Succeed())
			Expect(os.Symlink("real", "folder")).To(Succeed())
			Expect(os.Symlink("../target", "real/out")).To(Succeed())
			succeed("render", "--bindings", "agent1", "--template", "secrets.tmpl", "--output", "folder/out")
			Expect(read("target")).To(Equal("telegram=s3cret-value\n"))
			Expect(mode("target")).To(Equal(os.FileMode(0o600)))
			Expect(os.Readlink("real/out")).To(Equal("../target"))
		})

		It("refuses a folder before it reads a secret", func() {
			telegram()
			Expect(os.Unsetenv("TELEGRAM_BOT_TOKEN")).To(Succeed()) // reading it would be another error
			code, _, stderr := run("render", "--bindings", "agent1", "--template", "secrets.tmpl", "--output", "agent1")
			Expect(code).To(Equal(1))
			Expect(stderr).To(ContainSubstring("cannot write agent1: it is a folder"))
		})

		It("names a file that it cannot write", func() {
			telegram()
			code, _, stderr := run("render", "--bindings", "agent1", "--template", "secrets.tmpl", "--output", "no/such/out")
			Expect(code).To(Equal(1))
			Expect(stderr).To(ContainSubstring("cannot write no/such/out: "))
		})
	})

	// The process's own streams and devices, as in "--output /dev/stdout".
	Context("with --output for something that is open already", func() {
		// renderTo runs the command with stdout as its standard output. tty is
		// the one path that is a terminal.
		renderTo := func(stdout *os.File, tty string, args ...string) (int, string) {
			GinkgoHelper()
			var errs bytes.Buffer
			code := cli.Run(context.Background(), cli.Invocation{
				Args:   append([]string{"render", "--bindings", "agent1", "--template", "secrets.tmpl"}, args...),
				Stdin:  strings.NewReader(""),
				Stdout: stdout,
				Stderr: &errs,
				IsTerminal: func(f *os.File) bool {
					opened, err := f.Stat()
					Expect(err).NotTo(HaveOccurred())
					info, err := os.Stat(tty)
					return err == nil && os.SameFile(opened, info)
				},
			})
			Expect(errs.String()).NotTo(ContainSubstring("s3cret"))
			return code, errs.String()
		}
		create := func(name string, flags int) *os.File {
			GinkgoHelper()
			f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|flags, 0o644)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(f.Close)
			return f
		}
		// descriptor is the path of an open file, as /dev/stdout is.
		descriptor := func(f *os.File) string {
			path := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
			if _, err := os.Stat(path); err != nil {
				Skip("needs /proc")
			}
			return path
		}

		It("refuses a terminal before it reads a secret, also through a link", func() {
			telegram()
			Expect(os.Unsetenv("TELEGRAM_BOT_TOKEN")).To(Succeed()) // reading it would be another error
			Expect(os.Symlink(os.DevNull, "link")).To(Succeed())
			for _, output := range []string{os.DevNull, "link"} {
				code, stderr := renderTo(create("stdout", 0), os.DevNull, "--output", output)
				Expect(code).To(Equal(2))
				Expect(stderr).To(ContainSubstring("terminal"))
			}
		})

		It("writes made-up secrets to a terminal", func() {
			telegram()
			code, stderr := renderTo(create("stdout", 0), os.DevNull, "--output", os.DevNull, "--fake-secrets")
			Expect(stderr).To(BeEmpty())
			Expect(code).To(Equal(0))
		})

		It("continues standard output that goes to a file", func() {
			telegram()
			stdout := create("log", os.O_APPEND)
			Expect(stdout.WriteString("before\n")).To(Equal(7))
			before, err := stdout.Stat()
			Expect(err).NotTo(HaveOccurred())
			code, stderr := renderTo(stdout, "", "--output", descriptor(stdout))
			Expect(stderr).To(BeEmpty())
			Expect(code).To(Equal(0))
			Expect(stdout.WriteString("after\n")).To(Equal(6))
			Expect(read("log")).To(Equal("before\ntelegram=s3cret-value\nafter\n"))
			after, err := os.Stat("log")
			Expect(err).NotTo(HaveOccurred())
			Expect(os.SameFile(before, after)).To(BeTrue(), "the file was replaced")
		})

		It("refuses to replace a file that another descriptor has open", func() {
			telegram()
			other := create("other", 0)
			Expect(other.WriteString("before\n")).To(Equal(7))
			code, stderr := renderTo(create("stdout", 0), "", "--output", descriptor(other))
			Expect(code).To(Equal(1))
			Expect(stderr).To(ContainSubstring("is a file that is open already; give its own path"))
			Expect(read("other")).To(Equal("before\n"))
		})

		It("writes to a pipe", func() {
			telegram()
			r, w, err := os.Pipe()
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(r.Close)
			code, stderr := renderTo(create("stdout", 0), "", "--output", descriptor(w))
			Expect(w.Close()).To(Succeed())
			Expect(stderr).To(BeEmpty())
			Expect(code).To(Equal(0))
			Expect(io.ReadAll(r)).To(BeEquivalentTo("telegram=s3cret-value\n"))
		})
	})

	DescribeTable("reports a file that it cannot read", func(want string, args ...string) {
		telegram()
		Expect(os.WriteFile("b.yaml", []byte(bindingHead+"id: extra\npolicy: core.render.secrets\n"), 0o644)).To(Succeed())
		code, stdout, stderr := run(append([]string{"render", "--bindings", "b.yaml"}, args...)...)
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(HavePrefix("rap render: " + want))
	},
		Entry("template", "no.tmpl: no such file", "--template", "no.tmpl"),
		Entry("folder as template", "agent1: is a directory", "--template", "agent1"),
		Entry("values", "no.yaml: no such file", "--template", "agent.env.tmpl", "--values", "no.yaml"),
		Entry("settings", "no.yaml: no such file", "--template", "agent.env.tmpl", "--config", "no.yaml"),
	)

	It("fails for a secret with a wrong name in the template", func() {
		telegram()
		Expect(os.WriteFile("typo.tmpl", []byte("{{ range .bindings }}{{ .secrets.tokn | quote }}{{ end }}"), 0o644)).To(Succeed())
		code, stdout, stderr := run("render", "--bindings", "agent1", "--template", "typo.tmpl")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(Equal("rap render: typo.tmpl:1: .secrets.tokn has no value\n"))
	})

	It("gives templates every field of a rule", func() {
		write(map[string]string{
			"b.yaml": bindingHead + "id: api\npolicy: core.http.token\nparameters: { token: env://T, rules: [{ host: a.example.com }] }\n",
			"t.tmpl": "{{ range .bindings }}{{ range .parameters.rules }}{{ if .require }}required{{ end }} {{ .methods | toJson }} {{ .paths | toJson }} {{ .in | toJson }}{{ end }}{{ end }}",
		})
		Expect(succeed("render", "--bindings", "b.yaml", "--template", "t.tmpl", "--fake-secrets")).
			To(Equal(`required ["*"] ["/*"] [{"header":"Authorization","prefix":"Bearer "}]`))
	})

	It("checks a value from a pointer once it is real", func() {
		write(map[string]string{
			"b.yaml": bindingHead + "id: api\npolicy: core.http.bearer\nparameters: { token: env://T, header: env://H, hosts: [a.example.com] }\n",
			"t.tmpl": "x",
		})
		GinkgoT().Setenv("T", "s3cret-value")
		GinkgoT().Setenv("H", "s3cret header")
		succeed("validate", "--bindings", "b.yaml")
		code, stdout, stderr := run("render", "--bindings", "b.yaml", "--template", "t.tmpl")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(ContainSubstring("b.yaml:5: parameters.header: not a valid header name"))
	})

	DescribeTable("fails and names a function that templates do not have", func(call, name string) {
		write(map[string]string{"b.yaml": bindingHead + "id: extra\npolicy: core.render.secrets\n", "t.tmpl": call})
		code, stdout, stderr := run("render", "--bindings", "b.yaml", "--template", "t.tmpl")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect(stderr).To(And(ContainSubstring("t.tmpl:1: "), ContainSubstring(name)))
	},
		Entry("env", `{{ env "HOME" }}`, `"env"`),
		Entry("expandenv", `{{ expandenv "$HOME" }}`, `"expandenv"`),
		Entry("getHostByName", `{{ getHostByName "localhost" }}`, `"getHostByName"`),
	)

	It("takes a partial binding in which only values with a default are missing", func() {
		write(map[string]string{
			"b.yaml": bindingHead + "id: api\npolicy: core.http.bearer\nresolve: partial\nparameters: { token: env://T, hosts: [a.example.com] }\n",
			"t.tmpl": "{{ range .bindings }}{{ .parameters.header }}{{ end }}",
		})
		Expect(succeed("render", "--bindings", "b.yaml", "--template", "t.tmpl", "--fake-secrets")).To(Equal("Authorization"))
	})

	It("refuses a partial binding", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: api\npolicy: core.http.bearer\nresolve: partial\n", "t.tmpl": "x"})
		code, _, stderr := run("render", "--bindings", "b.yaml", "--template", "t.tmpl", "--fake-secrets")
		Expect(code).To(Equal(1))
		Expect(stderr).To(ContainSubstring("a partial binding cannot be rendered"))
	})
})

var _ = Describe("an external resolver", func() {
	// It leaves the file "called" and answers with its argument.
	const trace = "#!/bin/sh\n: > called\nprintf 's3cret %s' \"$1\"\n"

	BeforeEach(func() {
		write(map[string]string{
			".rap/config.yaml": configHead + "resolvers: { vault: { command: ../trace.sh } }\n",
			"trace.sh":         trace,
			"b.yaml":           bindingHead + "id: api\npolicy: core.http.bearer\nparameters: { token: 'vault://a b & c; touch d', hosts: [a.example.com] }\n",
			"t.tmpl":           secretsTemplate,
		})
	})

	It("is called by render, with the pointer as one argument", func() {
		Expect(succeed("render", "--bindings", "b.yaml", "--template", "t.tmpl")).To(Equal("api=s3cret vault://a b & c; touch d\n"))
		Expect("called").To(BeAnExistingFile())
	})

	DescribeTable("is not called by", func(args ...string) {
		Expect(succeed(args...)).NotTo(ContainSubstring("s3cret"))
		Expect("called").NotTo(BeAnExistingFile())
	},
		Entry("validate", "validate", "--bindings", "b.yaml"),
		Entry("show", "show", "--bindings", "b.yaml"),
		Entry("show --set", "show", "core.http.bearer", "--set", "token=vault://x"),
		Entry("render --fake-secrets", "render", "--bindings", "b.yaml", "--template", "t.tmpl", "--fake-secrets"),
	)

	It("ends when the run is cancelled", func() {
		Expect(os.WriteFile("trace.sh", []byte("#!/bin/sh\n: > called\nsleep 60\n"), 0o755)).To(Succeed())
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			defer cancel()
			for range 500 {
				if _, err := os.Stat("called"); err == nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		start := time.Now()
		code, stdout, _ := runWith(ctx, false, "render", "--bindings", "b.yaml", "--template", "t.tmpl", "--output", "out")
		Expect(code).To(Equal(1))
		Expect(stdout).To(BeEmpty())
		Expect("out").NotTo(BeAnExistingFile())
		Expect("called").To(BeAnExistingFile())
		Expect(time.Since(start)).To(BeNumerically("<", 20*time.Second))
	})
})
