# Go library

How to do from Go what the command does. The command is a thin layer over the package `github.com/0xcfff/rap`, so everything in the other guides applies.

The reference is in the doc comments. In a clone of the repository, `go doc -all .` prints them. The runnable examples are in [example_test.go](../../example_test.go).

There is no release yet, and the API can still change. To try it from another module, use a clone:

```sh
go mod edit -require github.com/0xcfff/rap@v0.0.0 -replace github.com/0xcfff/rap=../rap
go mod tidy
```

## Render from bindings

```go
engine, err := rap.New(rap.Options{LookupEnv: madeUp})
if err != nil {
	log.Fatal(err)
}
bindings, err := engine.Resolve(ctx, []string{"examples/database.yaml"}, rap.ReadSecrets)
if err != nil {
	log.Fatal(err)
}
result, err := engine.Render(ctx, "examples/database.env.tmpl", bindings, nil)
```

`madeUp` stands in for the environment in the example. Leave `LookupEnv` out to use the real one.

## Decide about a secret that everyone could read

`Seal` fails if a secret is also in a readable field of the profile. Set `OnReadableSecret` to decide about each case yourself. This accepts it in the parameters of the first binding, such as a user name that is the same as the password, and nowhere else:

```go
options := rap.SealOptions{
	Recipients: []string{key.Recipient().String()},
	OnReadableSecret: func(e *rap.ReadableSecretError) bool {
		fmt.Println(e)
		return e.Field == "bindings[0].parameters"
	},
}
```

If it returns false for one, `Seal` fails with a `*rap.ReadableSecretError` for each refused case. `errors.As` finds it.

## What to use

| To | Use | Command |
| --- | --- | --- |
| Describe a policy | `Engine.Describe` | `show`, `validate` |
| Check bindings without reading secrets | `Engine.Resolve` with `SkipSecrets` | `show`, `validate` |
| Find what is valid but likely wrong | `Warnings`; `Description.Unused` for a policy | `validate` |
| Get the values of bindings | `Engine.Resolve` with `ReadSecrets` or `FakeSecrets` | `render` |
| Fill a template | `Engine.Render` | `render` |
| Fill the cache | `Engine.Fetch` | `fetch` |
| Encrypt bindings, or complete a partial profile | `Engine.Seal` | `seal` |
| Open a profile | `Unseal`, then `ResolveProfile` for `Engine.Render` | `unseal`, `render --profile` |
| Check profiles | `CheckProfiles` | `validate --profile` |

## What to know

- Make a new `Engine` for each run. It reads every pointer once and keeps the value.
- `New` looks for the [settings](references.md#settings) of the repository and of the user if `Options.ConfigFile` is empty, as the command does. Name a file to read only that.
- `Options.DownloadTimeout` limits each download of a version. Default: 5 minutes.
- Warnings of an `Engine`, such as that for [a pointer without a resolver](bindings.md#pointers-and-plain-values), are dropped unless you set `Options.Warn`. `Resolve` does not call `Warnings`; `Seal` does.
- Errors in files are of type `*rap.Error` with file, line, field and reason. Several are joined: `errors.As` gives the first.
- Printing a `Parameter` hides a secret. Its field `Value`, and what `Render` and `Unseal` return, do not.
- The library does not refuse terminals and does not set file modes. That is up to you. `Engine.InputFiles` names settings, policies and files behind pointers that you should not replace with a result.
- The package imports the SOPS library, which reads [`/etc/sops/audit.yaml`](commands.md#files-and-environment) when your program starts.
