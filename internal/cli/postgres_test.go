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

// databaseTemplate is absolute, as specs change the current folder.
var databaseTemplate, _ = filepath.Abs("../../examples/database.env.tmpl")

// renderURL renders the connection string of a binding to core.db.postgres
// with examples/database.env.tmpl, through a file, as a user would.
func renderURL(host string, port int, database, username, password, sslmode string) string {
	GinkgoHelper()
	write(map[string]string{"b.yaml": bindingHead + fmt.Sprintf(`id: db
policy: core.db.postgres
parameters: { host: %q, port: %d, database: %q, username: %q, password: env://RAP_TEST_PASSWORD, sslmode: %s }
`, host, port, database, username, sslmode)})
	GinkgoT().Setenv("RAP_TEST_PASSWORD", password)
	Expect(succeed("render", "--bindings", "b.yaml", "--template", databaseTemplate, "--output", "db.env")).To(BeEmpty())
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
		Entry("with a host name that has a port", "db.example.com:5440", "db.example.com:5440"),
		Entry("with an IPv6 address that has a port", "[2001:db8::1]:5440", "[2001:db8::1]:5440"),
		Entry("with an IPv6 address in brackets", "[::1]", "[::1]:5433"),
	)

	DescribeTable("has other hosts and their ports as parameters", func(host, wantHosts, wantPorts string) {
		text := renderURL(host, 5433, "db", "user", "pw"+oddText, "disable")
		Expect(text).To(MatchRegexp(`^[A-Za-z0-9%:/@?=&._~-]+$`))
		u, err := url.Parse(text)
		Expect(err).NotTo(HaveOccurred())
		Expect(u.Host).To(BeEmpty())
		Expect(u.Path).To(Equal("/db"))
		Expect(u.Query()).To(Equal(url.Values{"host": {wantHosts}, "port": {wantPorts}, "sslmode": {"disable"}}))
	},
		Entry("a socket folder", "/var/run/postgresql", "/var/run/postgresql", "5433"),
		Entry("a socket folder with a port", "/var/run/postgresql:5440", "/var/run/postgresql", "5440"),
		Entry("a list", "db1,db2", "db1,db2", "5433,5433"),
		Entry("a list in which some have a port", "db1:5440,2001:db8::1,[::1]:5441,/tmp", "db1,2001:db8::1,::1,/tmp", "5440,5433,5441,5433"),
		Entry("an IPv6 address with a zone", "fe80::1%eth0", "fe80::1%eth0", "5433"),
		Entry("special characters", "/tmp/a b+c&d#e", "/tmp/a b+c&d#e", "5433"),
		Entry("nothing, for the default of the client", "", "", "5433"),
	)
})

var _ = Describe("show for core.db.postgres", func() {
	It("prints what it needs", func() {
		Expect(succeed("show", "core.db.postgres")).To(Equal(`core.db.postgres

Fill in:
  database  string, required
  host      string, required
  password  string, secret, required
  username  string, required
  port      number, default 5432
  sslmode   string, default verify-full
`))
	})

	It("prints a binding without its password", func() {
		write(map[string]string{"b.yaml": bindingHead +
			"id: db\npolicy: core.db.postgres\nparameters: { host: db.example.com, port: env://PORT, database: crm, username: app, password: env://P }\n"})
		Expect(succeed("show", "--bindings", "b.yaml")).To(Equal(`db: core.db.postgres

Fixed:
  database  crm
  host      db.example.com
  password  <secret>
  port      <env://PORT>
  sslmode   verify-full
  username  app
`))
	})
})
