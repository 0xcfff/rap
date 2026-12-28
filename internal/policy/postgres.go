package policy

import (
	"slices"
	"strings"

	"github.com/0xcfff/rap/internal/document"
)

// postgresPolicy is a connection to a PostgreSQL database.
var postgresPolicy = &corePolicy{name: "core.db.postgres", vars: []coreVariable{
	// Not checked: PostgreSQL takes names, addresses, socket folders and lists,
	// also with ports, and what it takes is up to the client.
	{name: "host", typ: document.String},
	{name: "port", typ: document.Number, def: 5432, check: checkPort},
	{name: "database", typ: document.String, check: checkDatabase},
	{name: "username", typ: document.String, check: checkLabel},
	{name: "password", typ: document.String, secret: true},
	{name: "sslmode", typ: document.String, def: "verify-full", check: checkSSLMode},
}}

// sslModes are the values that libpq knows, the weakest first.
var sslModes = []string{"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}

// checkDatabase refuses what libpq and others take for a whole connection string
// when it is given as the name of a database: it could name another host.
func checkDatabase(v *value) error {
	if s := v.scalar.(string); strings.Contains(s, "=") || strings.Contains(s, "://") {
		return v.errorf("must not contain = or ://, as some programs read such a name as a connection string, which can name another server")
	}
	return checkLabel(v)
}

func checkPort(v *value) error {
	if n, ok := v.scalar.(int); !ok || n < 1 || n > 65535 {
		return v.errorf("must be a whole number from 1 to 65535")
	}
	return nil
}

func checkSSLMode(v *value) error {
	if !slices.Contains(sslModes, v.scalar.(string)) {
		return v.errorf("must be one of %s", strings.Join(sslModes, ", "))
	}
	return nil
}
