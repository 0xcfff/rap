package cli_test

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// oddText has every character that means something in a URL, a quoted text or
// an encoding.
const oddText = `a+b%2Fc/d@e:f?g#h i"j'k&l=m\n;ä€ß%`

// renderURL renders the connection string of a binding to core.db.postgres
// with examples/database.env.tmpl, through a file, as a user would.
func renderURL(host string, port int, database, username, password, sslmode string) string {
	GinkgoHelper()
	template, err := filepath.Abs("../../examples/database.env.tmpl")
	Expect(err).NotTo(HaveOccurred())
	write(map[string]string{"b.yaml": bindingHead + fmt.Sprintf(`id: db
policy: core.db.postgres
parameters: { host: %q, port: %d, database: %q, username: %q, password: env://RAP_TEST_PASSWORD, sslmode: %s }
`, host, port, database, username, sslmode)})
	GinkgoT().Setenv("RAP_TEST_PASSWORD", password)
	Expect(succeed("render", "--bindings", "b.yaml", "--template", template, "--output", "db.env")).To(BeEmpty())
	line := read("db.env")
	Expect(line).To(And(HavePrefix("DB=postgres://"), HaveSuffix("\n")))
	return strings.TrimSuffix(strings.TrimPrefix(line, "DB="), "\n")
}

var _ = Describe("a PostgreSQL connection string", func() {
	DescribeTable("has every value encoded", func(host, wantHost string) {
		text := renderURL(host, 5433, "db"+oddText, "user"+oddText, "pw"+oddText, "verify-full")
		Expect(text).To(MatchRegexp(`^[A-Za-z0-9%:/@?=._~\[\]-]+$`), "nothing to quote in a shell or an environment file")
		u, err := url.Parse(text)
		Expect(err).NotTo(HaveOccurred())
		password, _ := u.User.Password()
		Expect([]string{u.Host, u.Path, u.User.Username(), password, u.RawQuery}).To(Equal(
			[]string{wantHost, "/db" + oddText, "user" + oddText, "pw" + oddText, "sslmode=verify-full"}))
		Expect(text).NotTo(ContainSubstring("+"), "libpq does not read + as a space")
	},
		Entry("with a host name", "db.example.com", "db.example.com:5433"),
		Entry("with an IPv4 address", "192.0.2.1", "192.0.2.1:5433"),
		Entry("with an IPv6 address", "2001:db8::1", "[2001:db8::1]:5433"),
	)
})
