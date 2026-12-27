package sopscompat_test

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	programEnv = "RAP_SOPS"         // the program to test with; default: sops in PATH
	requireEnv = "RAP_REQUIRE_SOPS" // a missing program is a failure
	randomEnv  = "RAP_SOPS_RANDOM"  // how many random files
	page       = "docs/engineering/sops-compatibility.md"
)

var sops struct{ path, version string }

func TestSopsCompatibilitySuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "SOPS Compatibility Suite")
}

var _ = BeforeSuite(func() {
	name := os.Getenv(programEnv)
	chosen := name != ""
	if !chosen {
		name = "sops"
	}
	path, err := exec.LookPath(name)
	if err != nil {
		if chosen || os.Getenv(requireEnv) != "" {
			Fail("cannot start the sops program " + strconv.Quote(name) + ": " + err.Error())
		}
		Skip("no sops in PATH; " + page + " says how to install it")
	}
	out, err := exec.Command(path, "--version", "--disable-version-check").Output()
	Expect(err).NotTo(HaveOccurred())
	sops.path = path
	sops.version, _, _ = strings.Cut(string(out), "\n")
})

// No spec may see the keys or settings of whoever runs it.
var _ = BeforeEach(func() {
	home := GinkgoT().TempDir()
	GinkgoT().Setenv("HOME", home)
	GinkgoT().Setenv("XDG_CONFIG_HOME", home)
	for _, v := range os.Environ() {
		if name, _, _ := strings.Cut(v, "="); strings.HasPrefix(name, "SOPS_") {
			GinkgoT().Setenv(name, "") // puts it back afterwards
			Expect(os.Unsetenv(name)).To(Succeed())
		}
	}
})

// randomCount is n, or what randomEnv asks for.
func randomCount(n int) int {
	GinkgoHelper()
	if text := os.Getenv(randomEnv); text != "" {
		var err error
		n, err = strconv.Atoi(text)
		Expect(err).NotTo(HaveOccurred(), randomEnv)
	}
	return n
}
