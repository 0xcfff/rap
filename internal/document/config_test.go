package document_test

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/document"
)

const configHead = "apiVersion: rap/v1\nkind: Config\n"

var _ = Describe("ReadConfig", func() {
	It("reads sources and resolvers with their positions", func() {
		c, err := document.ReadConfig("config.yaml", []byte(configHead+`sources:
  acme: github.com/acme/infra//access/policies
  long: { address: github.com/acme/other//., version: v1.2.0 }
  none: { address: github.com/acme/other//a }
  std: { version: v1.0.0 }
lookupPaths: [../policies, /srv/policies]
cacheDir: /var/cache/rap
resolvers:
  kpx:
    command: /usr/local/bin/resolve-kpx
    timeout: 15s
  op: { command: resolve-op }
`))
		Expect(err).NotTo(HaveOccurred())
		Expect(c.LookupPaths).To(Equal([]string{"../policies", "/srv/policies"}))
		Expect(c.CacheDir).To(Equal("/var/cache/rap"))
		Expect(c.Sources).To(Equal(map[string]document.Source{
			"acme": {Address: "github.com/acme/infra//access/policies"},
			"long": {Address: "github.com/acme/other//.", Version: "v1.2.0"},
			"none": {Address: "github.com/acme/other//a"},
			"std":  {Version: "v1.0.0"},
		}))
		Expect(c.Resolvers).To(Equal(map[string]document.ExternalResolver{
			"kpx": {Command: "/usr/local/bin/resolve-kpx", Timeout: 15 * time.Second},
			"op":  {Command: "resolve-op"},
		}))
		Expect(c.Source.Errorf("resolvers.kpx.command", "bad")).To(MatchError("config.yaml:12: resolvers.kpx.command: bad"))
	})

	It("accepts sources and resolvers without entries", func() {
		_, err := document.ReadConfig("config.yaml", []byte(configHead+"sources:\nresolvers:\n"))
		Expect(err).NotTo(HaveOccurred())
	})

	Context("with problems in the file", func() {
		const (
			scheme     = "must be the scheme alone, such as kpx: lowercase letters, digits, '+', '-' and '.', starting with a letter"
			stdAddress = "is built in and cannot be changed; only a default version can be given"
			timeout    = "must be a positive duration with a unit, such as 15s"
			source     = "must be a repository and a folder, such as github.com/acme/infra//policies, without a version"
		)
		resolver := func(s string) string { return configHead + "resolvers:\n  kpx: " + s + "\n" }
		DescribeTable("reports them",
			func(in string, want ...string) {
				_, err := document.ReadConfig("config.yaml", []byte(in))
				expectProblems(err, want...)
			},
			Entry("empty", "", "config.yaml: is empty"),
			Entry("other kind", policyHead, "config.yaml:2: kind: must be Config"),
			Entry("two documents", configHead+"---\n"+configHead, "config.yaml:4: holds more than one document; only one is allowed"),
			Entry("unknown field", configHead+"source: {}\n", "config.yaml:3: source: unknown field"),
			Entry("sources type", configHead+"sources: [a]\n", "config.yaml:3: sources: must be a map"),
			Entry("core", configHead+"sources:\n  core: github.com/a/b//c\n", "config.yaml:4: sources.core: is built in and cannot be redefined"),
			Entry("std", configHead+"sources:\n  std: github.com/a/b//c\n", "config.yaml:4: sources.std: "+stdAddress+", as { version: v1.0.0 }"),
			Entry("std without a value", configHead+"sources:\n  std:\n", "config.yaml:4: sources.std: "+stdAddress+", as { version: v1.0.0 }"),
			Entry("std with an address", configHead+"sources:\n  std: { address: "+secret+", version: v1.0.0 }\n", "config.yaml:4: sources.std.address: "+stdAddress),
			Entry("std without a version", configHead+"sources:\n  std: {}\n", "config.yaml:4: sources.std.version: is required"),
			Entry("std with another field", configHead+"sources:\n  std: { version: v1.0.0, url: x }\n", "config.yaml:4: sources.std.url: unknown field"),
			Entry("std version type", configHead+"sources:\n  std: { version: 1.0 }\n", "config.yaml:4: sources.std.version: must be a string"),
			Entry("core with a version", configHead+"sources:\n  core: { version: v1.0.0 }\n", "config.yaml:4: sources.core: is built in and cannot be redefined"),
			Entry("dotted prefix", configHead+"sources:\n  a.b: github.com/a/b//c\n", "config.yaml:4: sources: has a field with a wrong name"),
			Entry("source type", configHead+"sources:\n  a: { url: x }\n", "config.yaml:4: sources.a.url: unknown field", "config.yaml:4: sources.a.address: is required"),
			Entry("source list", configHead+"sources:\n  a: [x]\n", "config.yaml:4: sources.a: must be a string"),
			Entry("source version type", configHead+"sources:\n  a: { address: github.com/a/b//c, version: 1.0 }\n", "config.yaml:4: sources.a.version: must be a string"),
			Entry("source address in a map", configHead+"sources:\n  a: { address: u:"+secret+"@github.com/a/b//c }\n", "config.yaml:4: sources.a.address: "+source),
			Entry("lookup paths type", configHead+"lookupPaths: "+secret+"\n", "config.yaml:3: lookupPaths: must be a list of folders"),
			Entry("lookup path type", configHead+"lookupPaths:\n  - a\n  - 1\n", "config.yaml:5: lookupPaths[1]: must be the path of a folder"),
			Entry("empty lookup path", configHead+"lookupPaths: ['']\n", "config.yaml:3: lookupPaths[0]: must be the path of a folder"),
			Entry("relative cache", configHead+"cacheDir: ~/"+secret+"\n", "config.yaml:3: cacheDir: must be an absolute path; ~ and variables are not replaced"),
			Entry("cache type", configHead+"cacheDir: [a]\n", "config.yaml:3: cacheDir: must be a string"),
			Entry("source null", configHead+"sources:\n  a:\n", "config.yaml:4: sources.a: is required"),
			Entry("source, no folder", configHead+"sources:\n  a: github.com/a/"+secret+"\n", "config.yaml:4: sources.a: "+source),
			Entry("source, URL", configHead+"sources:\n  a: https://github.com/a/b\n", "config.yaml:4: sources.a: "+source),
			Entry("source, version", configHead+"sources:\n  a: github.com/a/b//c@v1.0.0\n", "config.yaml:4: sources.a: "+source),
			Entry("resolver type", resolver(secret), "config.yaml:4: resolvers.kpx: must be a map"),
			Entry("resolver field", resolver("{ command: x, args: [a] }"), "config.yaml:4: resolvers.kpx.args: unknown field"),
			Entry("no command", resolver("{ timeout: 1s }"), "config.yaml:4: resolvers.kpx.command: is required"),
			Entry("empty resolver", resolver(""), "config.yaml:4: resolvers.kpx.command: is required"),
			Entry("command list", resolver("{ command: [a, b] }"), "config.yaml:4: resolvers.kpx.command: must be a string"),
			Entry("no unit", resolver("{ command: x, timeout: 15 }"), "config.yaml:4: resolvers.kpx.timeout: "+timeout),
			Entry("bad timeout", resolver("{ command: x, timeout: "+secret+" }"), "config.yaml:4: resolvers.kpx.timeout: "+timeout),
			Entry("zero timeout", resolver("{ command: x, timeout: 0s }"), "config.yaml:4: resolvers.kpx.timeout: "+timeout),
			Entry("negative timeout", resolver("{ command: x, timeout: -1s }"), "config.yaml:4: resolvers.kpx.timeout: "+timeout),
			Entry("env", configHead+"resolvers:\n  env: { command: x }\n", "config.yaml:4: resolvers.env: is built in and cannot be redefined"),
			Entry("file", configHead+"resolvers:\n  file: { command: x }\n", "config.yaml:4: resolvers.file: is built in and cannot be redefined"),
			Entry("scheme with digit", configHead+"resolvers:\n  1p: { command: x }\n", "config.yaml:4: resolvers: has a field with a wrong name"),
			Entry("scheme with _", configHead+"resolvers:\n  k_x: { command: x }\n", "config.yaml:4: resolvers.k_x: "+scheme),
			Entry("scheme with ://", configHead+"resolvers:\n  kpx://: { command: x }\n", "config.yaml:4: resolvers: has a field with a wrong name"),
			Entry("upper-case scheme", configHead+"resolvers:\n  KPX: { command: x }\n", "config.yaml:4: resolvers.KPX: "+scheme),
		)
	})
})

var _ = Describe("ReadValues", func() {
	It("reads plain values with their positions", func() {
		v, err := document.ReadValues("v.yaml", []byte("name: agent\nports: [80, 443]\nnested: { on: true, none: }\nurl: env://NAME\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(v.Data).To(Equal(map[string]any{
			"name":   "agent",
			"ports":  []any{80, 443},
			"nested": map[string]any{"on": true, "none": nil},
			"url":    "env://NAME",
		}))
		Expect(v.Source.Errorf("nested.on", "bad")).To(MatchError("v.yaml:3: nested.on: bad"))
	})

	It("accepts an empty map", func() {
		v, err := document.ReadValues("v.yaml", []byte("{}\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(v.Data).To(BeEmpty())
	})

	DescribeTable("reports a problem in the file",
		func(in, want string) {
			_, err := document.ReadValues("v.yaml", []byte(in))
			expectProblems(err, want)
		},
		Entry("empty", "", "v.yaml: is empty"),
		Entry("list", "- "+secret+"\n", "v.yaml:1: must be a map"),
		Entry("two documents", "a: 1\n---\nb: 1\n", "v.yaml:3: holds more than one document; only one is allowed"),
		Entry("duplicate", "a: 1\nb: 2\na: "+secret+"\n", "v.yaml:3: a: is given twice"),
		Entry("number as key", "ports:\n  80: x\n", "v.yaml:2: ports: has a key that is not a string; put it in quotes"),
	)
})
