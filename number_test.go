package rap_test

import (
	"context"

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
		Entry("zeros at the start", "000000000000000000000001.5", "1.5"),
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
		write(map[string]string{"p.yaml": policyHead + "id: p\nextends: core.db.postgres\n"})
		_, err := engine(nil).Describe(context.Background(), "core.db.postgres", map[string]any{"port": "12345678901234567890"})
		Expect(err).To(MatchError(ContainSubstring("too large or has too many digits")))
	})

	It("is refused as text that is no number", func() {
		for _, text := range []string{"", "x", "0x1p4", "inf", "NaN", "1_000", " 1"} {
			_, err := read(text)
			expectProblem(err, "b.yaml", "parameters.n", "not a number")
		}
	})
})
