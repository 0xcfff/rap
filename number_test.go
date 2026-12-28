package rap_test

import (
	"context"
	"math"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
)

var _ = Describe("A number behind a pointer", func() {
	read := func(text string) (any, error) {
		GinkgoHelper()
		write(map[string]string{
			"p.yaml": policyHead + "id: p\nextends: core.http.bearer\nparameters: { token: '{{ var \"token\" }}', hosts: [a.example.com], header: 'x{{ .n }}' }\nvars: { n: { type: number } }\n",
			"b.yaml": bindingHead + "id: a\npolicy: ./p.yaml\nparameters: { token: env://TOKEN, n: env://N }\n",
		})
		got, err := resolve(engine(map[string]string{"TOKEN": secretValue, "N": text}), rap.ReadSecrets, "b.yaml")
		if err != nil {
			return nil, err
		}
		return values(got[0])["header"], nil
	}

	DescribeTable("is kept", func(text, want string) {
		Expect(read(text)).To(Equal("x" + want))
	},
		Entry("the largest integer", "9223372036854775807", "9223372036854775807"),
		Entry("the smallest integer", "-9223372036854775808", "-9223372036854775808"),
		Entry("a decimal", "0.1", "0.1"),
		Entry("17 digits", "0.30000000000000004", "0.30000000000000004"),
		Entry("zeros at the end", "1.5000000000000000000000", "1.5"),
		Entry("an exponent", "15e-1", "1.5"),
		Entry("a large one with an exponent", "1E20", "100000000000000000000"),
		Entry("zero", "-0.000e5", "-0"),
	)

	DescribeTable("is refused if it would change", func(text string) {
		_, err := read(text)
		expectProblem(err, "b.yaml", "parameters.n", "too large or has too many digits")
		Expect(err.Error()).NotTo(ContainSubstring(text))
	},
		Entry("an integer of more than 64 bits", "12345678901234567890"),
		Entry("one more than the largest integer", "9223372036854775808"),
		Entry("one less than the smallest integer", "-9223372036854775809"),
		Entry("the same as a decimal", "9007199254740993.0"),
		Entry("a decimal with many digits", "0.1234567890123456789"),
		Entry("a large one", "1e999"),
		Entry("a small one", "1e-999"),
		Entry("a very small one", "1e-99999999999999999999"),
	)

	It("is refused with a value for a try too", func() {
		_, err := engine(nil).Describe(context.Background(), "core.db.postgres", map[string]any{"port": "12345678901234567890"})
		Expect(err).To(MatchError(ContainSubstring("too large or has too many digits")))
	})

	It("is refused with zeros at the start, which some programs read as octal", func() {
		for _, text := range []string{"0755", "08", "-01", "00", "000001.5", "01e3"} {
			_, err := read(text)
			expectProblem(err, "b.yaml", "parameters.n", "the value starts with a zero, so it may not be meant as a decimal number; leave the zero out, or use a variable of type string")
		}
		_, err := engine(nil).Describe(context.Background(), "core.db.postgres", map[string]any{"port": "05432"})
		expectProblem(err, "Describe(set)", "port", "the value starts with a zero")
	})

	It("is refused in code if it is infinite or not a number, except in metadata", func() {
		for _, n := range []float64{math.Inf(1), math.Inf(-1), math.NaN()} {
			for _, v := range []any{n, rap.Secret(n), rap.Secret(map[string]any{"a": n})} {
				_, err := engine(nil).Resolve(context.Background(), []rap.Binding{{ID: "a", Policy: "core.render.secrets", Parameters: map[string]any{"n": v}}}, rap.ReadSecrets)
				expectProblem(err, `binding "a"`, "parameters.n", "is not a finite number")
			}
			_, err := engine(nil).Resolve(context.Background(), []rap.Binding{{ID: "a", Policy: "core.render.secrets", Metadata: map[string]any{"n": n}}}, rap.ReadSecrets)
			Expect(err).NotTo(HaveOccurred(), "files can have it there, for sops")
		}
	})

	It("is refused as text that is no number", func() {
		for _, text := range []string{"", "x", "0x1p4", "inf", "NaN", "1_000", " 1"} {
			_, err := read(text)
			expectProblem(err, "b.yaml", "parameters.n", "not a number")
		}
	})
})
