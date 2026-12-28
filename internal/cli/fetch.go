package cli

import (
	"bytes"
	"context"
	"fmt"

	"github.com/0xcfff/rap"
)

func fetch(ctx context.Context, inv *Invocation, args []string) error {
	var (
		in        input
		templates files
	)
	fs := newFlags("fetch")
	in.addTo(fs)
	fs.Lookup("offline").Usage = "refused, as fetch always downloads; rap validate --offline checks what is in the cache"
	fs.Var(&templates, "template", "`address` of a template; can be repeated")
	policies, err := parseFlags(inv, fs, args)
	switch {
	case err != nil:
		return err
	case in.offline:
		return usagef("--offline is not possible here, as fetch always downloads; rap validate --offline checks that everything is in the cache")
	case len(policies)+len(in.bindings)+len(templates) == 0:
		return usagef("nothing to fetch: give --bindings, --template or policy references")
	}
	engine, err := in.engine(inv, "fetch")
	if err != nil {
		return err
	}
	bindings, err := in.load(engine)
	if err != nil {
		return err
	}
	fetched, err := engine.Fetch(ctx, rap.FetchOptions{Policies: policies, Bindings: bindings, Templates: templates})
	if err != nil {
		return err
	}
	var out bytes.Buffer
	for _, v := range fetched {
		fmt.Fprintf(&out, "%s@%s  %s\n", v.Repository, v.Version, v.Commit)
	}
	if len(fetched) == 0 {
		out.WriteString("nothing to fetch: everything is local\n")
	}
	_, err = inv.Stdout.Write(out.Bytes())
	return err
}
