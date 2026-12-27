package cli_test

import (
	"context"
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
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
		const want = "TELEGRAM=0000000000:rap-telegram-placeholder\n"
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

	Context("on a terminal", func() {
		It("refuses to print secrets and reads none", func() {
			telegram()
			GinkgoT().Setenv("TELEGRAM_BOT_TOKEN", "") // reading it would be another error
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

		It("names a file that it cannot write", func() {
			telegram()
			code, _, stderr := run("render", "--bindings", "agent1", "--template", "secrets.tmpl", "--output", "no/such/out")
			Expect(code).To(Equal(1))
			Expect(stderr).To(ContainSubstring("cannot write no/such/out: "))
		})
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

	It("fails if a placeholder is part of another one", func() {
		write(map[string]string{
			"b.yaml": bindingsHead +
				"  - { id: a, policy: core.http.bearer, parameters: { token: env://T, hosts: [a.example.com], placeholder: xx } }\n" +
				"  - { id: b, policy: core.http.bearer, parameters: { token: env://T, hosts: [a.example.com], placeholder: xxx } }\n",
			"t.tmpl": "x",
		})
		code, _, stderr := run("render", "--bindings", "b.yaml", "--template", "t.tmpl", "--fake-secrets")
		Expect(code).To(Equal(1))
		Expect(stderr).To(ContainSubstring("bindings[1].parameters.placeholder: "))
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
			"rap.yaml": configHead + "resolvers: { vault: { command: ./trace.sh } }\n",
			"trace.sh": trace,
			"b.yaml":   bindingHead + "id: api\npolicy: core.http.bearer\nparameters: { token: 'vault://a b & c; touch d', hosts: [a.example.com] }\n",
			"t.tmpl":   secretsTemplate,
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
