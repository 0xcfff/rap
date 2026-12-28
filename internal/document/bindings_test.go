package document_test

import (
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/diag"
	"github.com/0xcfff/rap/internal/document"
)

const bindingHead = "apiVersion: rap/v1\nkind: PolicyBinding\n"

// write puts files into a new folder, makes it the current one for the spec,
// and so keeps the paths in errors short.
func write(files map[string]string) {
	GinkgoHelper()
	GinkgoT().Chdir(GinkgoT().TempDir())
	for name, text := range files {
		Expect(os.MkdirAll(filepath.Dir(name), 0o755)).To(Succeed())
		Expect(os.WriteFile(name, []byte(text), 0o644)).To(Succeed())
	}
}

var _ = Describe("LoadBindings", func() {
	It("reads all bindings of a folder with their positions", func() {
		dir := filepath.Join("..", "..", "testdata", "documents", "agent")
		got, err := document.LoadBindings([]string{dir}, nil)
		Expect(err).NotTo(HaveOccurred())

		list, several := filepath.Join(dir, "10-list.yaml"), filepath.Join(dir, "20-several.yml")
		var positions []string
		for i := range got {
			positions = append(positions, got[i].Source.Errorf("parameters.token", "bad").Error())
			got[i].Source, got[i].Base = diag.Source{}, ""
		}
		Expect(positions).To(Equal([]string{
			list + ":7: bindings[0].parameters.token: bad",
			list + ":8: bindings[1].parameters.token: bad",
			several + ":7: parameters.token: bad",
			several + ":14: parameters.token: bad",
		}))
		Expect(got).To(Equal([]document.Binding{
			{ID: "telegram", Policy: "std.telegram.bot@v1.0.0", Parameters: map[string]any{"token": "env://TELEGRAM_BOT_TOKEN"}},
			{ID: "crm", Policy: "./crm.yaml", Partial: true, Metadata: map[string]any{"envName": "CRM_TOKEN"}},
			{ID: "git", Policy: "core.http.bearer", Parameters: map[string]any{"token": "file://git-token", "hosts": []any{"git.example.com"}}},
			{ID: "extra", Policy: "core.render.secrets", Parameters: map[string]any{"session-key": "env://SESSION_KEY"}},
		}))
	})

	It("reads a single binding and a list entry alike", func() {
		const fields = "id: telegram\npolicy: ./p.yaml\nresolve: partial\nparameters:\n  token: env://T\n  rules: [{ host: a }]\nmetadata: { a: [1] }\n"
		write(map[string]string{
			"single.yaml": bindingHead + fields,
			"list.yaml": "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n  - " +
				strings.ReplaceAll(strings.TrimSpace(fields), "\n", "\n    ") + "\n",
		})
		load := func(file string) document.Binding {
			GinkgoHelper()
			b, err := document.LoadBindings([]string{file}, nil)
			Expect(err).NotTo(HaveOccurred())
			Expect(b).To(HaveLen(1))
			Expect(b[0].Source.File).To(Equal(file))
			Expect(b[0].Base).To(Equal(file))
			b[0].Source, b[0].Base = diag.Source{}, ""
			return b[0]
		}
		Expect(load("single.yaml")).To(Equal(load("list.yaml")))
	})

	It("keeps the order of the paths and sorts the files of a folder", func() {
		write(map[string]string{
			"z.yaml":   bindingHead + "id: z\npolicy: x\n",
			"d/b.yaml": bindingHead + "id: b\npolicy: x\n",
			"d/a.yaml": bindingHead + "id: a\npolicy: x\n",
		})
		// Neither is read: one has another extension, the other is a folder.
		Expect(os.Symlink("../z.yaml", "d/link.txt")).To(Succeed())
		Expect(os.Mkdir("d/folder.yaml", 0o755)).To(Succeed())

		got, err := document.LoadBindings([]string{"z.yaml", "d"}, nil)
		Expect(err).NotTo(HaveOccurred())
		var ids []string
		for _, b := range got {
			ids = append(ids, b.ID)
		}
		Expect(ids).To(Equal([]string{"z", "a", "b"}))
	})

	It("leaves out profiles in a folder", func() {
		write(map[string]string{
			"d/b.yaml": bindingHead + "id: b\npolicy: x\n",
			"d/p.yaml": "apiVersion: rap/v1\nkind: ResourceAccessProfile\nbindings: []\n",
		})
		got, err := document.LoadBindings([]string{"d"}, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(got).To(HaveLen(1))
	})

	It("warns of every folder without bindings and every empty list", func() {
		const nothing = "holds no bindings; folders in it are not read"
		write(map[string]string{
			"notes/notes.txt":    "",
			"notes/below/b.yaml": bindingHead + "id: below\npolicy: x\n",
			"list/b.yaml":        "apiVersion: rap/v1\nkind: PolicyBindings\nbindings: []\n",
			"profile/p.yaml":     "apiVersion: rap/v1\nkind: ResourceAccessProfile\nbindings: []\n",
			"full/b.yaml":        bindingHead + "id: b\npolicy: x\n",
			"full/none.yaml":     "apiVersion: rap/v1\nkind: PolicyBindings\nbindings: []\n",
			"broken/b.yaml":      "a: [", // its own problem is enough
		})
		var warnings []string
		warn := func(message string) { warnings = append(warnings, message) }
		got, err := document.LoadBindings([]string{"notes", "full", "list", "profile", "list/b.yaml"}, warn)
		Expect(err).NotTo(HaveOccurred())
		Expect(got).To(HaveLen(1))
		Expect(warnings).To(Equal([]string{
			"notes: " + nothing,
			"full/none.yaml:3: bindings: is empty",
			"list/b.yaml:3: bindings: is empty",
			"profile: " + nothing,
			"list/b.yaml:3: bindings: is empty",
		}))

		warnings = nil
		_, err = document.LoadBindings([]string{"broken"}, warn)
		expectProblems(err, "broken/b.yaml: not valid YAML, near line 1")
		Expect(warnings).To(BeEmpty())
	})

	Context("with problems in a file", func() {
		const (
			idSyntax = "must be lowercase letters, digits and hyphens, starting with a letter"
			list     = "apiVersion: rap/v1\nkind: PolicyBindings\n"
			good     = bindingHead + "id: a\npolicy: x\n"
		)
		DescribeTable("reports them and returns no bindings",
			func(in string, want ...string) {
				write(map[string]string{"d/b.yaml": in})
				got, err := document.LoadBindings([]string{"d"}, nil)
				expectProblems(err, want...)
				Expect(got).To(BeNil(), "bindings are returned with the error")
			},
			Entry("empty", "", "d/b.yaml: is empty"),
			Entry("foreign", "apiVersion: v1\nkind: Secret\n", "d/b.yaml:1: apiVersion: must be rap/v1"),
			Entry("unknown kind", "apiVersion: rap/v1\nkind: Binding\n", "d/b.yaml:2: kind: is not a kind of rap/v1"),
			Entry("built-in kind", "apiVersion: rap/v1\nkind: RenderSecretsPolicy\n", "d/b.yaml:2: kind: is only for the built-in core.render.secrets"),
			Entry("nothing given", bindingHead, "d/b.yaml:1: id: is required", "d/b.yaml:1: policy: is required"),
			Entry("unknown field", good+"extends: x\n", "d/b.yaml:5: extends: unknown field"),
			Entry("upper-case id", bindingHead+"id: Telegram\npolicy: x\n", "d/b.yaml:3: id: "+idSyntax),
			Entry("id with digit", bindingHead+"id: 1a\npolicy: x\n", "d/b.yaml:3: id: "+idSyntax),
			Entry("id with newline", bindingHead+"id: \"a\\n\"\npolicy: x\n", "d/b.yaml:3: id: "+idSyntax),
			Entry("id type", bindingHead+"id: 1\npolicy: x\n", "d/b.yaml:3: id: must be a string"),
			Entry("resolve none", good+"resolve: none\n", "d/b.yaml:5: resolve: must be full or partial"),
			Entry("resolve null", good+"resolve:\n", "d/b.yaml:5: resolve: must be full or partial"),
			Entry("resolve type", good+"resolve: true\n", "d/b.yaml:5: resolve: must be full or partial"),
			Entry("parameters type", good+"parameters: "+secret+"\n", "d/b.yaml:5: parameters: must be a map"),
			Entry("metadata type", good+"metadata: [a]\n", "d/b.yaml:5: metadata: must be a map"),
			Entry("missing space", good+"parameters: {token:"+secret+"}\n", "d/b.yaml:5: parameters: has a key without a value; a space may be missing after a colon"),
			Entry("no list", list, "d/b.yaml:1: bindings: is required"),
			Entry("list type", list+"bindings: { id: a }\n", "d/b.yaml:3: bindings: must be a list"),
			Entry("entry type", list+"bindings:\n  - "+secret+"\n", "d/b.yaml:4: bindings[0]: must be a map"),
			Entry("entry fields", list+"bindings:\n  - id: a\n    policy: x\n    kind: PolicyBinding\n  - id: b\n", "d/b.yaml:6: bindings[0].kind: unknown field", "d/b.yaml:7: bindings[1].policy: is required"),
			Entry("list field", list+"bindings: []\nid: a\n", "d/b.yaml:4: id: unknown field"),
			Entry("same id in list", list+"bindings:\n  - { id: a, policy: x }\n  - { id: a, policy: y }\n", "d/b.yaml:5: bindings[1].id: is already used at d/b.yaml:4"),
			Entry("same id in file", good+"---\n"+good, "d/b.yaml:8: id: is already used at d/b.yaml:3"),
			Entry("policy, wrong", policyHead, "d/b.yaml:1: extends: is required"),
			Entry("policy and more", good+"---\n"+policyHead+"extends: x\n", "d/b.yaml:6: holds more than one document; a policy file holds exactly one policy"),
			Entry("config, wrong", configHead+"x: 1\n", "d/b.yaml:3: x: unknown field"),
			Entry("several problems", bindingHead+"id: A\npolicy: x\n---\n"+bindingHead+"id: b\n", "d/b.yaml:3: id: "+idSyntax, "d/b.yaml:6: policy: is required"),
		)
	})

	It("reports the problems of all paths at once", func() {
		write(map[string]string{
			"base/a.yaml":  bindingHead + "id: a\npolicy: x\n",
			"agent/a.yaml": "apiVersion: rap/v1\nkind: PolicyBindings\nbindings:\n  - id: a\n    policy: y\n",
			"agent/b.yaml": "a: [" + secret,
			"agent/c.yaml": bindingHead + "id: c\n",
			"policy.yaml":  policyHead + "extends: x\n",
		})
		_, err := document.LoadBindings([]string{"base", "agent", "missing", "policy.yaml"}, nil)
		expectProblems(err,
			"agent/a.yaml:4: bindings[0].id: is already used at base/a.yaml:3",
			"agent/b.yaml: not valid YAML, near line 1",
			"agent/c.yaml:1: policy: is required",
			"missing: no such file or directory",
			"policy.yaml: holds no PolicyBinding or PolicyBindings",
		)
	})
})
