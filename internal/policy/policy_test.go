package policy_test

import (
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/policy"
)

var _ = DescribeTable("a secret parameter is never printed", func(verb string) {
	b := &policy.ResolvedBinding{Parameters: []policy.Parameter{{Name: "token", Value: "s3cret", Secret: true}}}
	got := fmt.Sprintf(verb, b.Parameters)
	Expect(got).NotTo(ContainSubstring("s3cret"))
	Expect(got).To(ContainSubstring("<secret>"))
},
	Entry(nil, "%v"),
	Entry(nil, "%+v"),
	Entry(nil, "%#v"),
	Entry(nil, "%s"),
	Entry(nil, "%q"),
	Entry(nil, "%x"),
)
