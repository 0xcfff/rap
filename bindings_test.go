package rap_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap"
)

type params = map[string]any

func bearer(p params) rap.Binding {
	all := params{"token": rap.Secret(secretValue), "hosts": []string{"api.example.com"}}
	for name, v := range p {
		all[name] = v
	}
	return rap.Binding{ID: "api", Policy: "core.http.bearer", Parameters: all}
}

func resolveOne(e *rap.Engine, s rap.Secrets, b rap.Binding) (params, error) {
	got, err := e.Resolve(context.Background(), []rap.Binding{b}, s)
	if err != nil {
		return nil, err
	}
	return values(got[0]), nil
}

var _ = Describe("Bindings made in code", func() {
	BeforeEach(isolate)

	const crm = policyHead + "id: crm\nextends: core.http.bearer\nparameters:\n  token: '{{ var \"token\" }}'\n  hosts: ['{{ .region }}.example.com']\n"
	const template = "{{ range .bindings }}{{ .id }} {{ .secrets.token }} {{ toJson .parameters.hosts }} {{ .metadata.owner }}\n{{ end }}{{ toJson .values }}"

	It("give the same as those from files, resolved, rendered and in a profile", func() {
		write(map[string]string{
			"dir/p/crm.yaml": crm, "dir/token": "s3cret-in-file\n", "t.tmpl": template,
			"dir/b.yaml": bindingsHead +
				"  - { id: crm, policy: ./p/crm.yaml, parameters: { token: file://token, region: eu }, metadata: { owner: me, tags: [a, 1] } }\n" +
				"  - { id: api, policy: core.http.bearer, parameters: { token: env://T, hosts: [api.example.com] }, metadata: { owner: you } }\n" +
				"  - { id: extra, policy: core.render.secrets, parameters: { a: env://T, b: { c: [s3cret-list, 7] } } }\n",
		})
		e := engine(map[string]string{"T": secretValue})
		loaded, err := e.LoadBindings([]string{"dir"})
		Expect(err).NotTo(HaveOccurred())
		made := []rap.Binding{
			{ID: "crm", Policy: "./p/crm.yaml", Dir: "dir", Parameters: params{"token": "file://token", "region": "eu"}, Metadata: params{"owner": "me", "tags": []any{"a", int64(1)}}},
			{ID: "api", Policy: "core.http.bearer", Parameters: params{"token": rap.Secret(secretValue), "hosts": []string{"api.example.com"}}, Metadata: params{"owner": "you"}},
			{ID: "extra", Policy: "core.render.secrets", Parameters: params{"a": rap.Secret(secretValue), "b": rap.Secret(params{"c": []any{"s3cret-list", 7}})}},
		}
		public := key("key.txt")
		var results []string
		for _, list := range [][]rap.Binding{loaded, made, {loaded[0], made[1], loaded[2]}} {
			for _, s := range []rap.Secrets{rap.SkipSecrets, rap.FakeSecrets, rap.ReadSecrets} {
				got, err := e.Resolve(context.Background(), list, s)
				Expect(err).NotTo(HaveOccurred())
				text, err := e.Render(context.Background(), "t.tmpl", got, nil)
				Expect(err).NotTo(HaveOccurred())
				if s != rap.ReadSecrets {
					Expect(string(text)).NotTo(ContainSubstring("s3cret"))
				}
				results = append(results, string(text))
			}
			sealed, err := e.Seal(context.Background(), list, to(public))
			Expect(err).NotTo(HaveOccurred())
			Expect(string(sealed)).NotTo(ContainSubstring("s3cret"))
			open, err := unseal(rap.ProfileFile{Name: "p", Data: sealed})
			Expect(err).NotTo(HaveOccurred())
			results = append(results, string(open))
		}
		Expect(results[4:8]).To(Equal(results[:4]))
		Expect(results[8:]).To(Equal(results[:4]))
		Expect(results[2]).To(And(ContainSubstring("crm s3cret-in-file"), ContainSubstring(`{"a":"s3cret-value","b":{"c":["s3cret-list",7]}}`)))
	})

	It("complete a first profile", func() {
		write(map[string]string{"a/crm.yaml": crm, "b/crm.yaml": crm})
		public := key("key.txt")
		e := engine(nil)
		first, err := e.Seal(context.Background(), []rap.Binding{{ID: "crm", Policy: "./crm.yaml", Dir: "a", Partial: true, Parameters: params{"region": "eu"}}}, to(public))
		Expect(err).NotTo(HaveOccurred())
		a := rap.ProfileFile{Name: "a", Data: first}
		o := to(public)
		o.Completes = []rap.ProfileFile{a}
		second, err := e.Seal(context.Background(), []rap.Binding{{ID: "crm", Policy: "./crm.yaml", Dir: "b", Parameters: params{"region": "eu", "token": rap.Secret("env://NOT_READ")}}}, o)
		Expect(err).NotTo(HaveOccurred())
		open, err := unseal(a, rap.ProfileFile{Name: "b", Data: second})
		Expect(err).NotTo(HaveOccurred())
		Expect(string(open)).To(And(ContainSubstring("eu.example.com"), ContainSubstring("env://NOT_READ")))
	})

	It("take local policies from the current folder by default", func() {
		write(map[string]string{"crm.yaml": crm})
		b := rap.Binding{ID: "crm", Policy: "./crm.yaml", Parameters: params{"token": rap.Secret(secretValue), "region": "eu"}}
		Expect(resolveOne(engine(nil), rap.ReadSecrets, b)).To(HaveKeyWithValue("token", secretValue))
		b.Dir = "nowhere"
		_, err := resolveOne(engine(nil), rap.ReadSecrets, b)
		expectProblem(err, `binding "crm"`, "policy", "file nowhere/crm.yaml does not exist")
	})

	It("resolve a text that looks like a pointer, but not one from Secret", func() {
		e := engine(map[string]string{"T": secretValue, "PREFIX": "x "})
		got, err := resolveOne(e, rap.ReadSecrets, bearer(params{"token": "env://T", "prefix": "env://PREFIX"}))
		Expect(err).NotTo(HaveOccurred())
		Expect(got).To(And(HaveKeyWithValue("token", secretValue), HaveKeyWithValue("prefix", "x ")))
		Expect(resolveOne(e, rap.ReadSecrets, bearer(params{"token": rap.Secret("env://T")}))).To(HaveKeyWithValue("token", "env://T"))

		var warnings []string
		e, err = rap.New(rap.Options{Warn: func(m string) { warnings = append(warnings, m) }})
		Expect(err).NotTo(HaveOccurred())
		_, err = resolveOne(e, rap.ReadSecrets, rap.Binding{ID: "x", Policy: "core.render.secrets", Parameters: params{"a": rap.Secret("evn://A"), "b": "evn://B"}})
		Expect(err).NotTo(HaveOccurred())
		Expect(warnings).To(ConsistOf(HavePrefix(`binding "x": parameters.b: looks like a pointer, but no resolver for evn://`)))
	})

	DescribeTable("take the natural values of Go", func(v, want any) {
		b := rap.Binding{ID: "x", Policy: "core.render.secrets", Parameters: params{"plain": v, "secret": rap.Secret(v)}, Metadata: params{"m": v}}
		got, err := engine(nil).Resolve(context.Background(), []rap.Binding{b}, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(values(got[0])).To(Equal(params{"plain": want, "secret": want}))
		Expect(got[0].Metadata).To(Equal(params{"m": want}))
	},
		Entry(nil, "a", "a"), Entry(nil, true, true), Entry(nil, 1, 1), Entry(nil, int8(-1), -1), Entry(nil, int16(1), 1), Entry(nil, int32(1), 1), Entry(nil, int64(1), 1),
		Entry(nil, uint(1), 1), Entry(nil, uint8(1), 1), Entry(nil, uint16(1), 1), Entry(nil, uint32(1), 1), Entry(nil, uint64(1), 1), Entry(nil, 1.5, 1.5),
		Entry(nil, []string{"a"}, []any{"a"}), Entry(nil, []string(nil), []any{}), Entry(nil, []int{1}, []any{1}), Entry(nil, []any{"a", nil}, []any{"a", nil}),
		Entry(nil, map[string]string{"a": "b"}, params{"a": "b"}), Entry(nil, params{"a": []map[string]bool{{"b": true}}}, params{"a": []any{params{"b": true}}}),
		Entry(nil, map[string][]string{"a": {"b"}}, params{"a": []any{"b"}}),
	)

	text := "s3cret"
	DescribeTable("refuse other values, with the name of the binding and the field", func(v any, field, reason string) {
		for place, b := range map[string]rap.Binding{
			"parameters.p":     {ID: "x", Policy: "core.render.secrets", Parameters: params{"p": v}},
			"metadata.p":       {ID: "x", Policy: "core.render.secrets", Metadata: params{"p": v}},
			"parameters.token": {ID: "x", Policy: "core.http.bearer", Parameters: params{"token": rap.Secret(v), "hosts": []string{"a.example.com"}}},
		} {
			at := place + field
			if place == "parameters.token" {
				at = place // no name inside a secret is shown
			}
			_, err := resolveOne(engine(nil), rap.ReadSecrets, b)
			expectProblem(err, `binding "x"`, at, reason)
		}
	},
		Entry(nil, time.Second, "", "is a Go value of type time.Duration; use string, bool,"),
		Entry(nil, []byte("s3cret"), "", "of type []uint8"), Entry(nil, float32(1), "", "of type float32"), Entry(nil, &text, "", "of type *string"),
		Entry(nil, map[int]string{1: "s3cret"}, "", "of type map[int]string"), Entry(nil, struct{ A string }{"s3cret"}, "", "of type struct"),
		Entry(nil, params{"a": []any{1, func() {}}}, ".a[1]", "of type func()"),
		Entry(nil, params{"s3cret name": time.Now()}, ".(hidden)", "of type time.Time"),
		Entry(nil, uint64(math.MaxUint64), "", "is too large for a number"),
		Entry("a Secret inside", []any{rap.Secret("s3cret")}, "[0]", "a rap.Secret can only be the whole value of a parameter"),
	)

	It("refuse a value that contains itself", func() {
		loop := params{}
		loop["again"] = loop
		wide := []any{nil, nil}
		wide[0], wide[1] = wide, wide
		for _, v := range []any{loop, wide, rap.Secret(loop), rap.Secret(wide)} {
			_, err := resolveOne(engine(nil), rap.ReadSecrets, rap.Binding{ID: "x", Policy: "core.render.secrets", Parameters: params{"p": v}})
			expectProblem(err, `binding "x"`, "parameters.p", "is too large, or contains itself")
		}
	})

	It("keep no reference to the maps and slices of the caller, and do not change them", func() {
		hosts, inside, meta := []string{"a.example.com"}, params{"k": "v"}, params{"m": []any{"x"}}
		secret := rap.Secret(inside)
		inside["k"] = "changed"
		b := []rap.Binding{
			{ID: "a", Policy: "core.http.bearer", Parameters: params{"token": rap.Secret("t"), "hosts": hosts}, Metadata: meta},
			{ID: "b", Policy: "core.render.secrets", Parameters: params{"s": secret}},
		}
		e := engine(nil)
		got, err := e.Resolve(context.Background(), b, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		values(got[0])["hosts"].([]any)[0] = "changed"
		got[0].Metadata["m"].([]any)[0] = "changed"
		values(got[1])["s"].(params)["k"] = "changed again"
		Expect(hosts).To(Equal([]string{"a.example.com"}))
		Expect(meta).To(Equal(params{"m": []any{"x"}}))
		got, err = e.Resolve(context.Background(), b, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(values(got[1])).To(Equal(params{"s": params{"k": "v"}}))
	})

	DescribeTable("name what is wrong", func(bindings []rap.Binding, file, field, reason string) {
		for _, s := range []rap.Secrets{rap.SkipSecrets, rap.ReadSecrets} {
			_, err := engine(nil).Resolve(context.Background(), bindings, s)
			expectProblem(err, file, field, reason)
		}
	},
		Entry("no ID", []rap.Binding{{Policy: "core.render.secrets"}}, "bindings[0]", "id", "is required"),
		Entry("a wrong ID, which can be a secret", []rap.Binding{{ID: "S3cret s3cret", Policy: "core.render.secrets"}}, "bindings[0]", "id", "must be lowercase letters"),
		Entry("no policy", []rap.Binding{{ID: "x"}}, `binding "x"`, "policy", "is required"),
		Entry("an ID twice", []rap.Binding{{ID: "x", Policy: "core.render.secrets"}, {ID: "x", Policy: "core.render.secrets"}}, `binding "x"`, "id", "is already used by bindings[0]"),
		Entry("a missing value", []rap.Binding{{ID: "x", Policy: "core.http.bearer"}}, `binding "x"`, "parameters.hosts", "required, but has no value"),
		Entry("a secret as text", []rap.Binding{bearer(params{"token": "s3cret"})}, `binding "api"`, "parameters.token", "is secret: use rap.Secret, or a pointer such as env://NAME, not the value itself"),
		Entry("a secret of another type", []rap.Binding{bearer(params{"token": rap.Secret(7)})}, `binding "api"`, "parameters.token", "must be a string, not a number"),
		Entry("a secret that is null", []rap.Binding{bearer(params{"token": rap.Secret(nil)})}, `binding "api"`, "parameters.token", "must be a string, not null"),
		Entry("an empty SecretValue", []rap.Binding{bearer(params{"token": rap.SecretValue{}})}, `binding "api"`, "parameters.token", "make it with rap.Secret"),
		Entry("a Secret for what is not secret", []rap.Binding{bearer(params{"header": rap.Secret("s3cret")})}, `binding "api"`, "parameters.header",
			"is not secret in the policy, so a profile and a template would show the secret: give the value without rap.Secret if everyone may read it"),
		Entry("a name that two share", []rap.Binding{{ID: "x", Policy: "core.render.secrets", Parameters: params{"a": 1}}, {ID: "y", Policy: "core.render.secrets", Parameters: params{"a": 1}}},
			`binding "y"`, "parameters.a", `binding "x" has the same name`),
	)

	It("name bindings with an ID that a file has too, by the file", func() {
		write(map[string]string{"b.yaml": bindingHead + "id: x\npolicy: core.render.secrets\nparameters: { a: 1 }\n"})
		e := engine(nil)
		loaded, err := e.LoadBindings([]string{"b.yaml"})
		Expect(err).NotTo(HaveOccurred())
		_, err = e.Resolve(context.Background(), append(loaded, rap.Binding{ID: "x", Policy: "core.render.secrets"}), rap.SkipSecrets)
		expectProblem(err, `binding "x"`, "id", "is already used at b.yaml:1")
		_, err = e.Resolve(context.Background(), append(loaded, loaded...), rap.SkipSecrets)
		expectProblem(err, "b.yaml", "id", "is already used at b.yaml:1")
	})

	It("are named in warnings", func() {
		other := bearer(nil)
		other.ID = "other"
		got, err := engine(nil).Resolve(context.Background(), []rap.Binding{bearer(nil), other}, rap.SkipSecrets)
		Expect(err).NotTo(HaveOccurred())
		Expect(rap.Warnings(got)).To(ConsistOf(MatchError(
			`binding "other": binding "other" and binding "api" can match the same request: api.example.com, any method, any path`)))
	})

	Describe("with a Secret", func() {
		It("print it nowhere", func() {
			type hidden struct {
				b rap.Binding
				s rap.SecretValue
				p *rap.SecretValue
			}
			s := rap.Secret(secretValue)
			b := bearer(nil)
			var out bytes.Buffer
			for _, v := range []any{s, &s, b, &b, b.Parameters, []any{s}, hidden{b, s, &s}, &hidden{b, s, &s}, errors.Join(fmt.Errorf("%v", s))} {
				for _, verb := range []string{"v", "+v", "#v", "s", "q", "x", "X", "d", "t", "p", "T", "10.3s", "e", "U", "c", "o"} {
					fmt.Fprintf(&out, "%"+verb+"\n", v)
				}
				fmt.Fprintln(&out, v)
				slog.New(slog.NewTextHandler(&out, nil)).Info("x", "v", v)
				slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "v", v)
			}
			for _, v := range []any{s, &s, b, map[string]any{"a": s}} {
				j, err := json.Marshal(v)
				Expect(err).NotTo(HaveOccurred())
				y, err := yaml.Marshal(v)
				Expect(err).NotTo(HaveOccurred())
				Expect(string(y)).To(ContainSubstring("<secret>"))
				out.Write(j)
				out.Write(y)
			}
			for _, form := range []string{"s3cret", "73336372", "[115 51", "0x73, 0x33"} {
				Expect(strings.ToLower(out.String())).NotTo(ContainSubstring(form))
			}
			Expect(fmt.Sprintln(s, s.String())).To(Equal("<secret> <secret>\n"))
		})

		It("are refused if the profile has it in a readable field, without printing it", func() {
			b := bearer(params{"prefix": secretValue})
			_, err := engine(nil).Seal(context.Background(), []rap.Binding{b}, to(key(GinkgoT().TempDir()+"/key.txt")))
			expectProblem(err, `binding "api"`, "parameters.token", "also in bindings[0].parameters of the profile")
		})
	})

	It("fill a rendered file", func() {
		write(map[string]string{"t.tmpl": template})
		b := bearer(nil)
		b.Metadata = params{"owner": "me"}
		e := engine(nil)
		got, err := e.Resolve(context.Background(), []rap.Binding{b}, rap.ReadSecrets)
		Expect(err).NotTo(HaveOccurred())
		text, err := e.Render(context.Background(), "t.tmpl", got, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(os.WriteFile("out", text, 0o600)).To(Succeed())
		Expect(string(text)).To(Equal("api s3cret-value [\"api.example.com\"] me\n{}"))
	})
})
