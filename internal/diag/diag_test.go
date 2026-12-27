package diag_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/diag"
)

var _ = Describe("Source.Errorf", func() {
	DescribeTable("names the full field and the closest known line",
		func(field, want string) {
			s := diag.Source{File: "b.yaml", Prefix: "bindings[1]", Lines: map[string]int{
				"bindings[1]":                  7,
				"bindings[1].parameters.rules": 9,
			}}
			Expect(s.Errorf(field, "bad")).To(MatchError(want))
		},
		Entry("a field with a line", "parameters.rules", "b.yaml:9: bindings[1].parameters.rules: bad"),
		Entry("a field inside one with a line", "parameters.rules[0].host", "b.yaml:9: bindings[1].parameters.rules[0].host: bad"),
		Entry("a field with only the document's line", "id", "b.yaml:7: bindings[1].id: bad"),
		Entry("the document itself", "", "b.yaml:7: bindings[1]: bad"),
	)

	It("leaves out an unknown line", func() {
		Expect(diag.Source{File: "x"}.Errorf("id", "bad")).To(MatchError("x: id: bad"))
	})
})
