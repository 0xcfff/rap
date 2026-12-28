package cli_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("a value that fills a part of a path", func() {
	const reason = "p.yaml:6: parameters.paths[0]: tenant fills only a part of this path"
	BeforeEach(func() {
		write(map[string]string{
			"p.yaml": policyHead + "id: p\nextends: core.http.bearer\nparameters:\n  paths: ['/v1/tenants/{{ .tenant }}']\n" +
				"  token: '{{ var \"token\" }}'\n  hosts: [a.example.com]\n",
			"open.yaml": bindingHead + "id: x\npolicy: ./p.yaml\nresolve: partial\n",
			"star.yaml": bindingHead + "id: x\npolicy: ./p.yaml\nparameters: { token: env://T, tenant: '*' }\n",
			"read.yaml": bindingHead + "id: x\npolicy: ./p.yaml\nparameters: { token: env://T, tenant: env://TENANT }\n",
			"t.tmpl":    "",
		})
		GinkgoT().Setenv("T", "s3cret-value")
		GinkgoT().Setenv("TENANT", "s3cret/*")
	})

	It("cannot widen it in a binding", func() {
		Expect(fail(1, "validate", "--bindings", "star.yaml")).To(ContainSubstring(reason))
		Expect(fail(1, "render", "--bindings", "read.yaml", "--template", "t.tmpl")).To(ContainSubstring(reason))
	})

	It("cannot widen it in the profile of a second party", func() {
		recipient := makeKey("key.txt")
		succeed("seal", "--bindings", "open.yaml", "-r", recipient, "--output", "a.profile")
		for _, file := range []string{"star.yaml", "read.yaml"} {
			Expect(fail(1, "seal", "--profile", "a.profile", "-r", recipient, "--bindings", file, "--output", "b.profile")).To(
				ContainSubstring("tenant fills only a part of this path"))
			Expect("b.profile").NotTo(BeAnExistingFile())
		}
	})
})
