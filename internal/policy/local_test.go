package policy_test

import (
	"context"
	"errors"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

const testdata = "../../testdata/policy/"

var _ = Describe("LocalLoader", func() {
	load := func(ref string, from policy.Address) (*policy.Loaded, error) {
		return policy.LocalLoader{}.Load(context.Background(), ref, from)
	}
	evaluator := policy.NewEvaluator(policy.LocalLoader{})

	DescribeTable("refuses", func(ref string, from policy.Address, reason string) {
		_, err := load(ref, from)
		Expect(err).To(MatchError(ContainSubstring(reason)))
	},
		Entry(nil, "github.com/acme/infra//access/crm.yaml@v1.2.0", policy.Address{}, "Git"),
		Entry(nil, "std.telegram.bot@v1.0.0", policy.Address{}, "Git"),
		Entry(nil, "policy.yaml", policy.Address{}, "./"),
		Entry(nil, "/etc/policy.yaml", policy.Address{}, "./"),
		Entry(nil, "./base.yaml", policy.Address{Repository: "github.com/acme/infra", Commit: "0", Path: "a.yaml"}, "Git"),
		Entry(nil, "./nothing.yaml", policy.Address{Path: testdata + "crm.yaml"}, "does not exist"),
		Entry(nil, "./shared", policy.Address{Path: testdata + "crm.yaml"}, "cannot read"),
	)

	It("reports problems in the file under its name", func() {
		_, err := load("./broken.yaml", policy.Address{Path: testdata + "crm.yaml"})
		var d *diag.Error
		Expect(errors.As(err, &d)).To(BeTrue(), "error: %v", err)
		Expect(d.File).To(Equal(filepath.Clean(testdata + "broken.yaml")))
	})

	It("looks relative to the file that contains the reference", func() {
		ref, from := "./crm.yaml", policy.Address{Path: testdata + "binding.yaml"}
		for _, want := range []string{"crm.yaml", "shared/base.yaml", "common.yaml"} {
			p, err := load(ref, from)
			Expect(err).NotTo(HaveOccurred())
			Expect(p.Address).To(Equal(policy.Address{Path: filepath.Clean(testdata + want)}))
			ref, from = p.Policy.Extends, p.Address
		}
	})

	It("loads a chain", func() {
		b := document.Binding{
			Source: diag.Source{File: testdata + "binding.yaml"}, ID: "crm", Policy: "./crm.yaml",
			Parameters: object{"token": "env://T"},
		}
		r, err := evaluator.Evaluate(context.Background(), b, &fakePointers{})
		Expect(err).NotTo(HaveOccurred())
		v := values(r.Parameters)
		Expect(v).To(HaveKeyWithValue("hosts", list{"crm.example.com"}))
		Expect(v).To(HaveKeyWithValue("methods", list{"GET"}))
		Expect(v).To(HaveKeyWithValue("token", secretValue))
	})

	It("lets the evaluator find a cycle", func() {
		_, err := evaluator.Describe(context.Background(), testdata+"cycle-a.yaml", nil)
		Expect(err).To(MatchError(ContainSubstring("cycle: ")))
	})

	It("resolves the Telegram binding from its files", func() {
		bindings, _, err := document.LoadBindings([]string{"../../testdata/telegram/binding.yaml"})
		Expect(err).NotTo(HaveOccurred())
		r, err := evaluator.Evaluate(context.Background(), bindings[0], &fakePointers{})
		Expect(err).NotTo(HaveOccurred())
		Expect(r.Policy).To(Equal("core.http.token"))
		Expect(values(r.Parameters)).To(Equal(object{
			"token":       secretValue,
			"placeholder": "0000000000:rap-telegram-placeholder",
			"rules":       list{rule(object{"host": "api.telegram.org", "in": list{object{"path": true}}})},
		}))
		Expect(secrets(r.Parameters)).To(Equal("token"))
	})

	It("takes a reference given to Describe relative to the current folder", func() {
		GinkgoT().Chdir("../../testdata/telegram")
		d, err := evaluator.Describe(context.Background(), "./policy.yaml", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(openNames(d.Open)).To(Equal("token"))
	})
})
