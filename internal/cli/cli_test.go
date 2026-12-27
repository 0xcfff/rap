package cli_test

import (
	"bytes"
	"context"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/cli"
)

// run executes the command in-process.
func run(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errs bytes.Buffer
	code = cli.Run(context.Background(), cli.Invocation{
		Args: args, Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errs,
	})
	return code, out.String(), errs.String()
}

var _ = Describe("Run", func() {
	It("prints the tool and format versions", func() {
		code, stdout, stderr := run("", "version")
		Expect(code).To(Equal(0))
		Expect(stderr).To(BeEmpty())
		Expect(stdout).To(HavePrefix("rap "))
		Expect(stdout).To(HaveSuffix("\nformat rap/v1\n"))
	})

	DescribeTable("rejects wrong usage with exit code 2 and a message on stderr only",
		func(args ...string) {
			code, stdout, stderr := run("", args...)
			Expect(code).To(Equal(2))
			Expect(stdout).To(BeEmpty())
			Expect(stderr).NotTo(BeEmpty())
		},
		Entry("no command"),
		Entry("unknown command", "nonsense"),
		Entry("unknown flag", "version", "--nonsense"),
		Entry("unexpected argument", "version", "extra"),
	)
})

var _ = Describe("ParseFlags", func() {
	It("accepts flags after positional arguments, up to --", func() {
		fs := cli.NewFlags("test")
		set := fs.String("set", "", "")
		got, err := cli.ParseFlags(&cli.Invocation{}, fs, []string{"a", "--set", "x=1", "b", "--", "--c", "d"})
		Expect(err).NotTo(HaveOccurred())
		Expect(*set).To(Equal("x=1"))
		Expect(got).To(Equal([]string{"a", "b", "--c", "d"}))
	})
})
