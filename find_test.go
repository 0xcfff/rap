package rap_test

import (
	"context"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap"
)

var _ = Describe("Finding a policy by its ID", func() {
	policyWith := func(id string) string {
		return "apiVersion: rap/v1\nkind: ResourceAccessPolicy\nid: " + id + `
title: Made up
extends: core.http.bearer
vars: { team: { default: sales } }
parameters:
  token: '{{ var "token" }}'
  hosts: ["{{ .team }}.example.com"]
`
	}
	files := func() map[string]string {
		return map[string]string{
			"access/crm.yaml":      policyWith("crm.api"),
			"access/other.yml":     policyWith("other"),
			"access/bindings.yaml": bindingHead + "id: x\npolicy: ./crm.yaml\n",
			"access/README.md":     "id: crm.api",
			"access/deep/crm.yaml": policyWith("deep"),
			"more/more.yaml":       policyWith("more"),
		}
	}

	It("gives a reference for Describe and for a binding", func() {
		write(files())
		e := engine(nil)
		ref, err := e.FindPolicy("crm.api", "more", "access")
		Expect(err).NotTo(HaveOccurred())
		Expect(ref).To(Equal("./access/crm.yaml"))
		d, err := e.Describe(context.Background(), ref, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(d.ID).To(Equal("crm.api"))
		Expect(d.Open).To(ConsistOf(
			rap.Variable{Name: "token", Type: "string", Secret: true, Required: true},
			rap.Variable{Name: "team", Type: "string", Default: "sales"},
		))
	})

	It("takes a folder outside the current one, also as an absolute path", func() {
		write(files())
		folder, err := filepath.Abs("access")
		Expect(err).NotTo(HaveOccurred())
		GinkgoT().Chdir("more")
		for _, f := range []string{"../access", folder} {
			ref, err := engine(nil).FindPolicy("crm.api", f)
			Expect(err).NotTo(HaveOccurred())
			Expect(ref).To(Equal("../access/crm.yaml"))
		}
	})

	It("looks in the current folder if none is given", func() {
		write(map[string]string{"crm.yaml": policyWith("crm.api")})
		Expect(engine(nil).FindPolicy("crm.api")).To(Equal("./crm.yaml"))
	})

	It("knows the core policies", func() {
		write(nil)
		Expect(engine(nil).FindPolicy("core.http.bearer")).To(Equal("core.http.bearer"))
	})

	It("fails if the ID is missing, ambiguous or in a folder that cannot be read", func() {
		write(files())
		e := engine(nil)
		_, err := e.FindPolicy("deep", "access")
		Expect(err).To(MatchError("no policy with the ID deep in access; folders in them are not read"))
		_, err = e.FindPolicy("crm.api", "missing")
		expectProblem(err, "missing", "", "no such file or directory")

		Expect(os.WriteFile("more/copy.yaml", []byte(policyWith("crm.api")), 0o600)).To(Succeed())
		_, err = e.FindPolicy("crm.api", "access", "more")
		expectProblem(err, "more/copy.yaml", "id", "is also the ID of access/crm.yaml")
		Expect(e.FindPolicy("crm.api", "access", "./access")).To(Equal("./access/crm.yaml"))

		Expect(os.WriteFile("access/broken.yaml", []byte("a: ["), 0o600)).To(Succeed())
		_, err = e.FindPolicy("crm.api", "access")
		expectProblem(err, "access/broken.yaml", "", "")
	})
})
