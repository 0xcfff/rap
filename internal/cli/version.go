package cli

import (
	"context"
	"fmt"

	"github.com/0xcfff/rap"
)

func version(ctx context.Context, inv *Invocation, args []string) error {
	rest, err := parseFlags(inv, newFlags("version"), args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("unexpected argument %q", rest[0])
	}
	_, err = fmt.Fprintf(inv.Stdout, "rap %s\nformat %s\n", rap.Version(), rap.FormatVersion)
	return err
}
