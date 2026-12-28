package sopscompat_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/document"
)

// notWritten are the fields of the types below that are not in a file.
const notWritten = ""

// written says where the fields of a profile are in a file. A star is any name.
var written = map[string]string{
	"Profile.Source": notWritten, "Profile.Completes": "completes", "Profile.Metadata": "metadata.*",
	"Profile.Bindings": "bindings[]", "Profile.Policies": "policies[]", "Profile.Sealed": "sops",
	"Sealed.Source": notWritten, "Sealed.Recipients": "sops.age[]", "Sealed.LastModified": "sops.lastmodified", "Sealed.MAC": "sops.mac",
	"Recipient.Key": "sops.age[].recipient", "Recipient.EncryptedKey": "sops.age[].enc",
	"ProfileBinding.Source": notWritten, "ProfileBinding.ID": "bindings[].id", "ProfileBinding.ResolvedFrom": "bindings[].resolvedFrom",
	"ProfileBinding.Policy": "bindings[].policy", "ProfileBinding.PolicyID": "bindings[].policyId", "ProfileBinding.PolicyTitle": "bindings[].policyTitle", "ProfileBinding.Partial": "bindings[].resolved", "ProfileBinding.Parameters": "bindings[].parameters.*",
	"ProfileBinding.Secrets": "bindings[].secrets[]", "ProfileBinding.Metadata": "bindings[].metadata.*",
	"Secret.Name": "bindings[].secrets[].name", "Secret.Value": "bindings[].secrets[].secretValue",
	"CarriedPolicy.Address": "policies[].address", "CarriedPolicy.Policy": "policies[]",
	"Policy.Source": notWritten, "Policy.ID": "policies[].id", "Policy.Title": "policies[].title", "Policy.Extends": "policies[].extends", "Policy.Vars": "policies[].vars.*", "Policy.Parameters": "policies[].parameters.*",
	"Var.Type": "policies[].vars.*.type", "Var.Default": "policies[].vars.*.default", "Var.HasDefault": "policies[].vars.*.default", "Var.Secret": "policies[].vars.*.secret",
}

// alsoWritten are the places that come from no field.
var alsoWritten = []string{
	"apiVersion", "kind", "bindings", "policies", "metadata", "bindings[].parameters", "bindings[].metadata", "bindings[].secrets",
	"bindings[].secrets[].encoding", "policies[].vars", "policies[].parameters", "sops.age", "sops.encrypted_regex", "sops.version",
}

// free are the places whose content is up to users.
var free = regexp.MustCompile(`^(metadata|bindings\[\]\.(metadata|parameters)|policies\[\]\.parameters)\.\*|^policies\[\]\.vars\.\*\.default`)

// places collects where a file has something.
func places(at string, v any, r map[string]bool) {
	if m := free.FindString(at); m != "" {
		r[m] = true
		return
	}
	r[at] = true
	switch v := v.(type) {
	case fields:
		for _, f := range v {
			name := f.name.(string)
			switch at {
			case "metadata", "bindings[].metadata", "bindings[].parameters", "policies[].vars", "policies[].parameters":
				name = "*"
			}
			places(strings.TrimPrefix(at+"."+name, "."), f.value, r)
		}
	case list:
		for _, item := range v {
			places(at+"[]", item, r)
		}
	}
}

// source calls f for every file of rap itself, without specs.
func source(dir string, f func(name, text string)) {
	GinkgoHelper()
	root := filepath.Join("..", "..", dir)
	Expect(filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return err
		}
		data, err := os.ReadFile(name)
		f(name, string(data))
		return err
	})).To(Succeed())
}

const newCase = "add a case to kindsOfFiles in files_test.go, then the entry here; see " + page

var _ = Describe("The suite covers", func() {
	used, policies := map[string]bool{}, map[string]bool{}
	BeforeEach(func() {
		if len(used) > 0 {
			return
		}
		for _, k := range kindsOfFiles {
			files, _, err := k.seal()
			Expect(err).NotTo(HaveOccurred())
			for _, f := range files {
				tree := readYAML(f.Data)
				places("", tree, used)
				for _, b := range tree.get("bindings").(list) {
					policies[b.(fields).get("policy").(string)] = true
				}
			}
		}
		delete(used, "")
	})

	It("every field of the profile document", func() {
		for _, t := range []any{
			document.Profile{}, document.Sealed{}, document.Recipient{}, document.ProfileBinding{}, document.Secret{},
			document.CarriedPolicy{}, document.Policy{}, document.Var{},
		} {
			t := reflect.TypeOf(t)
			for i := range t.NumField() {
				name := t.Name() + "." + t.Field(i).Name
				place, known := written[name]
				Expect(known).To(BeTrue(), "the field %s is new: %s", name, newCase)
				if place != notWritten {
					Expect(used).To(HaveKey(place), "no case has %s, the field %s: %s", place, name, newCase)
				}
			}
		}
	})

	It("every place that a file has", func() {
		known := map[string]bool{}
		for _, place := range written {
			known[place] = true
		}
		for _, place := range alsoWritten {
			known[place] = true
			Expect(used).To(HaveKey(place), "no case has it: %s", newCase)
		}
		for place := range used {
			Expect(known).To(HaveKey(place), "rap writes something new: %s", newCase)
		}
	})

	It("every core policy", func() {
		names := map[string]bool{}
		source("internal/policy", func(_, text string) {
			for _, m := range regexp.MustCompile(`"(core\.[a-z]+\.[a-z.]+)"`).FindAllStringSubmatch(text, -1) {
				names[m[1]] = true
			}
		})
		Expect(names).NotTo(BeEmpty())
		for name := range names {
			Expect(policies).To(HaveKey(name), newCase)
		}
	})

	It("every call that encrypts a file", func() {
		var calls []string
		source(".", func(name, text string) {
			for range strings.Count(text, "sopsfile.Encrypt(") {
				calls = append(calls, name)
			}
		})
		Expect(calls).To(HaveLen(1), fmt.Sprintf("Engine.Seal is the only one with cases here: %s", newCase))
	})
})
