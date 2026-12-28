package policy_test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/0xcfff/rap/internal/document"
	"github.com/0xcfff/rap/internal/policy"
)

// postgresWith binds core.db.postgres with one value changed.
func postgresWith(name string, value any) document.Binding {
	p := object{"host": "db.example.com", "database": "crm", "username": "app", "password": "env://P"}
	p[name] = value
	return binding("core.db.postgres", p)
}

var _ = Describe("core.db.postgres", func() {
	It("has defaults for port and sslmode", func() {
		r := mustEvaluate(nil, postgresWith("host", "db.example.com"))
		Expect(r.Policy).To(Equal("core.db.postgres"))
		Expect(values(r.Parameters)).To(Equal(object{
			"host": "db.example.com", "port": 5432, "database": "crm",
			"username": "app", "password": secretValue, "sslmode": "verify-full",
		}))
		Expect(secrets(r.Parameters)).To(Equal("password"))
	})

	DescribeTable("requires", func(name string) {
		b := postgresWith("port", 5432)
		delete(b.Parameters, name)
		_, err := evaluate(nil, b)
		expectError(err, "b.yaml", "parameters."+name, "required")
	},
		Entry(nil, "host"), Entry(nil, "database"), Entry(nil, "username"), Entry(nil, "password"),
	)

	DescribeTable("accepts", func(name string, value any) {
		Expect(values(mustEvaluate(nil, postgresWith(name, value)).Parameters)).To(HaveKeyWithValue(name, value))
	},
		Entry(nil, "host", "localhost"),
		Entry(nil, "host", "192.0.2.1"),
		Entry(nil, "host", "2001:db8::1"),
		Entry("a host with a port", "host", "db.example.com:5433"),
		Entry("an IPv6 address with a port", "host", "[2001:db8::1]:5433"),
		Entry("an IPv6 zone", "host", "fe80::1%eth0"),
		Entry("a socket folder", "host", "/var/run/postgresql"),
		Entry("several hosts", "host", "db1,db2:5433,[::1]"),
		Entry("the default of the client", "host", ""),
		Entry(nil, "port", 1),
		Entry(nil, "port", 65535),
		Entry("special characters", "database", `crm +%/@:?#'"&ä`),
		Entry("special characters", "username", `app +%/@:?#'"&ä`),
		Entry(nil, "sslmode", "disable"),
		Entry(nil, "sslmode", "allow"),
		Entry(nil, "sslmode", "prefer"),
		Entry(nil, "sslmode", "require"),
		Entry(nil, "sslmode", "verify-ca"),
		Entry(nil, "sslmode", "verify-full"),
	)

	DescribeTable("refuses", func(name string, value any, reason string) {
		_, err := evaluate(nil, postgresWith(name, value))
		expectError(err, "b.yaml", "parameters."+name, reason)
	},
		Entry("port 0", "port", 0, "1 to 65535"),
		Entry("a negative port", "port", -1, "1 to 65535"),
		Entry("a port that is too high", "port", 65536, "1 to 65535"),
		Entry("half a port", "port", 5432.5, "1 to 65535"),
		Entry("a port as a string", "port", "5432", "number"),
		Entry("an empty database", "database", "", "empty"),
		Entry("a database of two lines", "database", "s3cret\nx", "line"),
		Entry("a database that is a list of settings", "database", "host=s3cret.example.net sslmode=disable", "must not contain = or ://, as some programs read such a name as a connection string, which can name another server"),
		Entry("a database that is a connection string", "database", "postgres://s3cret.example.net/crm", "must not contain = or ://"),
		Entry("an empty username", "username", "", "empty"),
		Entry("a username with a zero byte", "username", "s3cret\x00", "line"),
		Entry("an unknown sslmode", "sslmode", "s3cret", "verify-full"),
		Entry("sslmode in capitals", "sslmode", "Require", "verify-full"),
		Entry("a literal password", "password", "s3cret", "use a pointer"),
		Entry("a variable of the policies for HTTP", "prefix", "s3cret", "unknown variable"),
	)

	It("can be extended like the others", func() {
		l := fakeLoader{"p.yaml": {Extends: "core.db.postgres", Parameters: object{
			"host": "{{ .stage }}.db.example.com", "database": "crm",
			"username": `{{ var "username" }}`, "password": `{{ var "password" }}`,
		}}}
		d, err := describe(l, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(d.Open).To(ConsistOf(
			policy.Variable{Name: "password", Type: document.String, Secret: true, Required: true},
			policy.Variable{Name: "stage", Type: document.String, Required: true},
			policy.Variable{Name: "username", Type: document.String, Required: true},
		))
		_, err = evaluate(l, binding("./p.yaml", object{"stage": "eu", "username": "app", "password": "env://P", "sslmode": "disable"}))
		expectError(err, "b.yaml", "parameters.sslmode", "is sealed by p.yaml")
	})
})
