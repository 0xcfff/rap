package rap_test

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestRapSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Rap Suite")
}

// No spec may read the settings of whoever runs it.
var _ = BeforeEach(func() { GinkgoT().Setenv("XDG_CONFIG_HOME", GinkgoT().TempDir()) })
