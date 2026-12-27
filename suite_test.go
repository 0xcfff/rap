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
