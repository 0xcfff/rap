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

var _ = Describe("Source", func() {
	s := diag.Source{File: "b.yaml", Prefix: "bindings[0]", Lines: map[string]int{
		"bindings[0].parameters":                             3,
		"bindings[0].parameters.tokn":                        4,
		diag.Join("bindings[0].parameters", "s3cret x.y"):    5,
		diag.Join("bindings[0].parameters", "s3cret\x00[0]"): 6,
	}}

	DescribeTable("shows a key only if it looks like a name, and always finds its line",
		func(key, field, name string) {
			Expect(s.Errorf(diag.Join("parameters", key)+"[1]", "bad")).To(MatchError(field))
			Expect(s.NameErrorf("parameters", key, "unknown")).To(MatchError(name))
		},
		Entry("name", "tokn",
			"b.yaml:4: bindings[0].parameters.tokn[1]: bad", "b.yaml:4: bindings[0].parameters.tokn: unknown"),
		Entry("name of another script", "größe",
			"b.yaml:3: bindings[0].parameters.größe[1]: bad", "b.yaml:3: bindings[0].parameters.größe: unknown"),
		Entry("other text", "s3cret x.y",
			"b.yaml:5: bindings[0].parameters.(hidden)[1]: bad", "b.yaml:5: bindings[0].parameters: has a field with a wrong name"),
		Entry("text with the character that marks a hidden key", "s3cret\x00[0]",
			"b.yaml:6: bindings[0].parameters.(hidden)[1]: bad", "b.yaml:6: bindings[0].parameters: has a field with a wrong name"),
	)
})
