# Library at a glance

The public API of `rap` on one page, for programmers who want to know which type or function they need. Package `github.com/0xcfff/rap`. The command `rap` is a thin layer over it. Details: [library.md](library.md).

## Concepts

| Concept | Go | Meaning |
| --- | --- | --- |
| Policy | a file, by reference | How a system is accessed: hosts, paths, place of the secret. Holds no secret. |
| Binding | `Binding` | A policy with its inputs. From files or made in code. |
| Secret | `Secret(v)`, or a pointer such as `env://NAME` | A value that is never printed. |
| Resolved binding | `ResolvedBinding` | Everything filled in, ready for a template or your own code. |
| Profile | bytes | Resolved bindings with encrypted secrets, for another party. A SOPS file. |
| Engine | `Engine` | Does the work of one run: finds policies, reads each secret once. |

```text
files ──LoadBindings──┐
                      ├─> []Binding ──Resolve──> []*ResolvedBinding ──Render──> file
code ─────────────────┘        │                          ▲
                               └──Seal──> profile ──Unseal, ResolveProfile
```

## Functions

| Step | Function |
| --- | --- |
| Start | `New(Options)` returns an `Engine` |
| Configure | `Options`: `LookupPaths`, `Sources`, `Resolvers`, `CacheDir`, `Offline`; `NoConfig` ignores all settings files |
| Read bindings | `Engine.LoadBindings(paths)` |
| Fill them in | `Engine.Resolve(ctx, bindings, mode)`; the mode is `ReadSecrets`, `FakeSecrets` or `SkipSecrets` |
| Write a file | `Engine.Render(ctx, template, resolved, valuesFiles)` |
| Send to another party | `Engine.Seal(ctx, bindings, SealOptions)`; with `Completes` it adds to a first profile |
| Open | `Unseal(ctx, files, UnsealOptions)`, then `ResolveProfile(ctx, file, mode)` |
| Find a policy | `Engine.FindPolicy(ctx, id)` searches everything configured, downloads if needed, and describes it |
| See what it expects | `Engine.Describe(ctx, reference, nil)`: name, type, secret, required and default of each parameter |
| Check | `Warnings` for resolved bindings, `CheckProfiles` for profiles |
| Download ahead | `Engine.Fetch(ctx, policies, bindings, templates)` |

## Examples

What a policy expects. For a path or a reference such as `std.telegram.bot@v1.0.0` use `Describe`:

```go
engine, err := rap.New(rap.Options{LookupPaths: []string{"examples/policies"}})
if err != nil {
	log.Fatal(err)
}
policy, err := engine.FindPolicy(context.Background(), "crm.database")
if err != nil {
	log.Fatal(err)
}
fmt.Println(policy.Title, "in", policy.Reference)
for _, v := range policy.Open {
	fmt.Println(v.Name, v.Type, "secret:", v.Secret, "required:", v.Required, "default:", v.Default)
}
```

Bindings made in code, sealed for a recipient:

```go
engine, err := rap.New(rap.Options{})
if err != nil {
	return nil, err
}
return engine.Seal(ctx, []rap.Binding{{
	ID:         "crm-database",
	Policy:     "./examples/policies/crm-database.yaml",
	Parameters: map[string]any{"username": "agent", "password": rap.Secret(password)},
}}, rap.SealOptions{Recipients: []string{publicKey}})
```

## Rules

- Make a new `Engine` for each run.
- `Seal` stops if a secret could reach the wrong party. `SealOptions.OnRisk` lets your code decide.
- Problems in files and bindings are `*rap.Error`: file or binding, line, field, reason; never a secret.
- Warnings go to `Options.Warn`; without it they are dropped.
- `Render` and `Unseal` return readable secrets. Where they go is up to you.
- Policies cannot be made in code yet.
