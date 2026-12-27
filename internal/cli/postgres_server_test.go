package cli_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	// serverVar holds the connection string of an administrator of a server,
	// version 16 or later, that asks for passwords with scram-sha-256.
	serverVar = "RAP_TEST_POSTGRES"
	// binariesVar names a folder with the binaries of a server, which the
	// specs then start. If they are missing, they are downloaded into it.
	binariesVar = "RAP_TEST_POSTGRES_BINARIES"
)

// startServer runs a server with an empty database folder until the spec ends
// and returns the connection string of its administrator. The server has no TLS.
func startServer(binaries string) string {
	GinkgoHelper()
	binaries, err := filepath.Abs(binaries)
	Expect(err).NotTo(HaveOccurred())
	dir := GinkgoT().TempDir()

	// The library asks for the password in clear text by default.
	hba := filepath.Join(dir, "hba.conf")
	Expect(os.WriteFile(hba, []byte("host all all 127.0.0.1/32 scram-sha-256\nhost all all ::1/128 scram-sha-256\n"), 0o600)).To(Succeed())

	free, err := net.Listen("tcp", "localhost:0")
	Expect(err).NotTo(HaveOccurred())
	port := uint32(free.Addr().(*net.TCPAddr).Port)
	Expect(free.Close()).To(Succeed())

	config := embeddedpostgres.DefaultConfig().
		Version(embeddedpostgres.V18).
		Port(port).
		Encoding("UTF8").Locale("C").
		CachePath(filepath.Join(binaries, "download")).
		BinariesPath(filepath.Join(binaries, string(embeddedpostgres.V18))).
		RuntimePath(filepath.Join(dir, "run")).
		DataPath(filepath.Join(dir, "data")).
		StartParameters(map[string]string{"hba_file": hba, "unix_socket_directories": ""}).
		StartTimeout(time.Minute).
		Logger(GinkgoWriter)
	server := embeddedpostgres.NewDatabase(config)
	Expect(server.Start()).To(Succeed())
	DeferCleanup(server.Stop)
	return config.GetConnectionURL() + "?sslmode=disable"
}

func connect(ctx context.Context, url string) *pgx.Conn {
	GinkgoHelper()
	conn, err := pgx.Connect(ctx, url)
	// Not Expect(err): Gomega prints everything in an error, here also the
	// password in url.
	Expect(err == nil).To(BeTrue(), "cannot connect to the PostgreSQL server; the cause is left out, as it holds the password")
	DeferCleanup(func(ctx context.Context) error { return conn.Close(ctx) })
	return conn
}

var _ = Describe("a spec that cannot reach the PostgreSQL server", func() {
	It("fails without telling the password", func(ctx context.Context) {
		message := InterceptGomegaFailure(func() { connect(ctx, "postgres://admin:s3cret-pw@127.0.0.1:1/db?sslmode=disable") })
		Expect(message).To(HaveOccurred())
		shown := strings.Contains(message.Error(), "s3cret-pw")
		Expect(shown).To(BeFalse(), "the password is in the message")
	})
})

var _ = Describe("a PostgreSQL server", Ordered, func() {
	var (
		admin   *pgx.Conn
		sslmode = "disable"
	)

	BeforeAll(func(ctx context.Context) {
		url := os.Getenv(serverVar)
		if url == "" {
			binaries := os.Getenv(binariesVar)
			if binaries == "" {
				Skip("no PostgreSQL server: set " + serverVar + " to the connection string of an administrator, or " +
					binariesVar + " to a folder for server binaries, which are downloaded into it")
			}
			url = startServer(binaries)
		}
		admin = connect(ctx, url)
		var version int
		Expect(admin.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version)).To(Succeed())
		Expect(version).To(BeNumerically(">=", 160000), "older servers do not tell how a user was authenticated")
		var ssl bool
		Expect(admin.QueryRow(ctx, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").Scan(&ssl)).To(Succeed())
		if ssl {
			sslmode = "require" // a test server hardly has a certificate that can be verified
		}
	})

	// execute runs a statement in which the server itself quotes the names (%I)
	// and texts (%L).
	execute := func(ctx context.Context, format string, args ...string) {
		GinkgoHelper()
		var statement string
		Expect(admin.QueryRow(ctx, "SELECT format($1, VARIADIC $2::text[])", format, args).Scan(&statement)).To(Succeed())
		_, err := admin.Exec(ctx, statement)
		Expect(err).NotTo(HaveOccurred())
	}

	DescribeTable("accepts the rendered connection string", func(ctx context.Context, name, password string) {
		// The random part keeps runs on a shared server apart. A name has at most 63 bytes.
		name = "rap" + rand.Text()[:8] + name
		execute(ctx, "CREATE ROLE %I LOGIN PASSWORD %L", name, password)
		DeferCleanup(func(ctx context.Context) { execute(ctx, "DROP ROLE %I", name) })
		execute(ctx, "CREATE DATABASE %I", name)
		DeferCleanup(func(ctx context.Context) { execute(ctx, "DROP DATABASE %I WITH (FORCE)", name) })

		server := admin.Config()
		url := func(password string) string {
			GinkgoHelper()
			return renderURL(server.Host, int(server.Port), name, name, password, sslmode)
		}
		var user, database, identity string
		Expect(connect(ctx, url(password)).QueryRow(ctx, "SELECT current_user, current_database(), system_user").
			Scan(&user, &database, &identity)).To(Succeed())
		Expect([]string{user, database}).To(Equal([]string{name, name}))
		Expect(identity).To(Equal("scram-sha-256:"+name), "how the user was authenticated")

		_, err := pgx.Connect(ctx, url(password+"x"))
		var refused *pgconn.PgError
		Expect(errors.As(err, &refused)).To(BeTrue(), "a wrong password is not refused by the server")
		Expect(refused.Code).To(Equal("28P01"), "invalid_password")
	},
		Entry("with plain text", "plain", "made-up-password"),
		Entry("with every special character", oddText, oddText),
		Entry("with text that looks encoded", "%2B+%20", "%2B+%20%%25"),
		Entry("with spaces and quotes at the ends", ` "x' `, ` '"x"' `),
	)
})
