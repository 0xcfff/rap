package cli_test

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestCliSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Cli Suite")
}

// No spec may read the settings of whoever runs it.
var _ = BeforeEach(func() { GinkgoT().Setenv("XDG_CONFIG_HOME", GinkgoT().TempDir()) })
