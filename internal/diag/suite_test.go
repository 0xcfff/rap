package diag_test

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestDiagSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Diag Suite")
}
