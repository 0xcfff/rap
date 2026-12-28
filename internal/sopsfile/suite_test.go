package sopsfile_test

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestSopsfileSuite(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Sopsfile Suite")
}
