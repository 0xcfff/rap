package sopscompat_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/sopsfile"
)

// identity is an age key pair.
type identity struct{ public, private string }

func ordinary() identity {
	GinkgoHelper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // the usual kind of age key; the deprecation only recommends the newer hybrid kind
	Expect(err).NotTo(HaveOccurred())
	return identity{id.Recipient().String(), id.String()}
}

func hybrid() identity {
	GinkgoHelper()
	id, err := age.GenerateHybridIdentity()
	Expect(err).NotTo(HaveOccurred())
	return identity{id.Recipient().String(), id.String()}
}

// file writes the private key to a file, as age-keygen does.
func (id identity) file() string {
	GinkgoHelper()
	name := filepath.Join(GinkgoT().TempDir(), "key.txt")
	Expect(os.WriteFile(name, []byte("# made for a spec\n"+id.private+"\n"), 0o600)).To(Succeed())
	return name
}

// refusal is what sops said when it failed.
type refusal struct{ said string }

func (r *refusal) Error() string { return r.said }

// run starts sops for a YAML file, in an environment with nothing but the key.
// It has no assertions, so that several runs can go on at the same time.
func (id identity) run(input []byte, args ...string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "sopscompat")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	name, key := filepath.Join(dir, "profile.yaml"), filepath.Join(dir, "key.txt")
	if err := errors.Join(os.WriteFile(name, input, 0o600), os.WriteFile(key, []byte(id.private), 0o600)); err != nil {
		return nil, err
	}
	var out, said bytes.Buffer
	cmd := exec.Command(sops.path, append(append([]string{"--config", os.DevNull}, args...), name)...)
	cmd.Env = []string{"HOME=" + dir, "SOPS_AGE_KEY_FILE=" + key, "SOPS_DISABLE_VERSION_CHECK=1"}
	cmd.Stdout, cmd.Stderr = &out, &said
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return nil, &refusal{fmt.Sprintf("%v: %s", err, strings.ReplaceAll(strings.TrimSpace(said.String()), name, "profile.yaml"))}
	}
	return out.Bytes(), err
}

func (id identity) sopsEncrypt(plain []byte) ([]byte, error) {
	return id.run(plain, "encrypt", "--age", id.public, "--encrypted-regex", document.EncryptedRegex)
}

func (id identity) sopsYAML(sealed []byte) ([]byte, error) { return id.run(sealed, "decrypt") }

func (id identity) sopsJSON(sealed []byte) ([]byte, error) {
	return id.run(sealed, "decrypt", "--output-type", "json")
}

// rapDecrypt opens any file with rap, also one that is not a profile.
func (id identity) rapDecrypt(sealed []byte) ([]byte, error) {
	GinkgoHelper()
	var file struct {
		Sops struct {
			Age          []struct{ Recipient, Enc string }
			MAC          string `yaml:"mac"`
			LastModified string `yaml:"lastmodified"`
		}
	}
	Expect(yaml.Unmarshal(sealed, &file)).To(Succeed())
	m := &document.Sealed{MAC: file.Sops.MAC}
	for _, r := range file.Sops.Age {
		m.Recipients = append(m.Recipients, document.Recipient{Key: r.Recipient, EncryptedKey: r.Enc})
	}
	var err error
	m.LastModified, err = time.Parse(time.RFC3339, file.Sops.LastModified)
	Expect(err).NotTo(HaveOccurred())
	keys, err := sopsfile.ReadPrivateKeys([]byte(id.private))
	Expect(err).NotTo(HaveOccurred())
	return sopsfile.Decrypt(sealed, m, keys)
}

// failure explains why a case failed. All values in the specs are made up, so
// the file can be shown.
func failure(what string, file []byte, details ...any) string {
	text := string(file)
	if limit := 4000; len(text) > limit {
		text = text[:limit] + "\n... (shortened)"
	}
	for _, d := range details {
		what += fmt.Sprintf("\n  %v", d)
	}
	return fmt.Sprintf(`SOPS compatibility is broken: %s
case: %s
program: %s (%s), seed %d
What to do: %s. Report the failure to the user with its reason and the
possible fixes. Do not weaken or skip the case.
file:
%s`, what, CurrentSpecReport().FullText(), sops.version, sops.path, GinkgoRandomSeed(), page, text)
}

// expectSame proves that a file by rap is a SOPS file with the content of plain.
// Only sops and the YAML library judge it.
func (id identity) expectSame(plain, sealed []byte) {
	GinkgoHelper()
	want := readYAML(plain)
	if problems := wronglyEncrypted(want, sealed); len(problems) > 0 {
		Fail(failure("other fields are encrypted than intended", sealed, problems...))
	}

	var (
		wg                                 sync.WaitGroup
		output, data, reference, own       []byte
		outputErr, jsonErr, refErr, ownErr error
	)
	wg.Go(func() { output, outputErr = id.sopsYAML(sealed) })
	if inJSON(want) {
		wg.Go(func() { data, jsonErr = id.sopsJSON(sealed) })
	}
	wg.Go(func() {
		if reference, refErr = id.sopsEncrypt(plain); refErr == nil {
			own, ownErr = id.sopsYAML(reference)
		}
	})
	wg.Wait()

	if outputErr != nil {
		Fail(failure("sops cannot decrypt a file by rap", sealed, "sops said: "+outputErr.Error()))
	}
	if inJSON(want) {
		if jsonErr != nil {
			Fail(failure("sops cannot write a file by rap as JSON", sealed, "sops said: "+jsonErr.Error()))
		}
		if d := differences(want, readJSON(data)); len(d) > 0 {
			Fail(failure("sops reads other values than were sealed", plain, d...))
		}
	}
	// The YAML that sops writes is broken for some texts. It must be right for all others.
	if survives(want) {
		if d := differences(want, readYAML(output)); len(d) > 0 {
			Fail(failure("sops writes other values as YAML than were sealed", plain, d...))
		}
	}

	if refErr != nil {
		Fail(failure("rap seals what sops refuses to encrypt", plain, "sops said: "+refErr.Error()))
	}
	files := map[string][]byte{"rap": sealed}
	switch {
	case ownErr == nil:
		// Also where it is broken it is what sops makes of its own file.
		if !bytes.Equal(own, output) {
			Fail(failure("sops writes other YAML for a file by rap than for its own", plain, "its own:\n"+string(own), "by rap:\n"+string(output)))
		}
		if !hasMergeKey(want) { // rap refuses merge keys, which sops makes of such names
			files["sops"] = reference
		}
	case survives(readable(want)) && !hasNegativeZero(parseYAML(plain)):
		Fail(failure("sops cannot decrypt its own file, for a reason that is not known", reference, "sops said: "+ownErr.Error()))
	}

	for name, file := range files {
		opened, err := id.rapDecrypt(file)
		if err != nil {
			Fail(failure("rap cannot open a file by "+name, file, "rap said: "+err.Error()))
		}
		if d := differences(want, readYAML(opened)); len(d) > 0 {
			Fail(failure("rap reads other values than were sealed in a file by "+name, plain, d...))
		}
	}
}

// seals encrypts a document with rap and proves that the result is right.
func seals(plain string) []byte {
	GinkgoHelper()
	id := ordinary()
	sealed, err := sopsfile.Encrypt([]byte(plain), []string{id.public})
	if err != nil {
		Fail(failure("rap refuses to seal a file", []byte(plain), "rap said: "+err.Error()))
	}
	id.expectSame([]byte(plain), sealed)
	return sealed
}
