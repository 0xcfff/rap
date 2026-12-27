package policy

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/0xcfff/rap/internal/document"
)

// postgresPolicy is a connection to a PostgreSQL database. It has no
// placeholder: no proxy replaces the password on the way.
var postgresPolicy = &corePolicy{name: "core.db.postgres", vars: []coreVariable{
	{name: "host", typ: document.String, check: checkHostOnly},
	{name: "port", typ: document.Number, def: 5432, check: checkPort},
	{name: "database", typ: document.String, check: checkLabel},
	{name: "username", typ: document.String, check: checkLabel},
	{name: "password", typ: document.String, secret: true},
	{name: "sslmode", typ: document.String, def: "verify-full", check: checkSSLMode},
}}

// sslModes are the values that libpq knows, the weakest first.
var sslModes = []string{"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}

// checkHostOnly checks a host whose port is a variable of its own.
func checkHostOnly(v *value) error {
	s := v.scalar.(string)
	if _, err := netip.ParseAddr(s); err != nil && strings.Contains(s, ":") {
		return v.errorf("not a valid host: use only a name or an IP address; the port has its own variable")
	}
	return checkHost(v)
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
