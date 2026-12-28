# Go library

How to do from Go what the command does. The command is a thin layer over the package `github.com/0xcfff/rap`, so everything in the other guides applies.

The reference is in the doc comments. In a clone of the repository, `go doc -all .` prints them. The runnable examples are in [example_test.go](../../example_test.go).

There is no release yet, and the API can still change. To try it from another module, use a clone:

```sh
go mod edit -require github.com/0xcfff/rap@v0.0.0 -replace github.com/0xcfff/rap=../rap
go mod tidy
```

## Render from files

```go
engine, err := rap.New(rap.Options{LookupEnv: madeUp})
if err != nil {
	log.Fatal(err)
}
files, err := engine.LoadBindings([]string{"examples/database.yaml"})
if err != nil {
	log.Fatal(err)
}
bindings, err := engine.Resolve(ctx, files, rap.ReadSecrets)
if err != nil {
	log.Fatal(err)
}
result, err := engine.Render(ctx, "examples/database.env.tmpl", bindings, nil)
```

`madeUp` stands in for the environment in the example. Leave `LookupEnv` out to use the real one.

## Configure the engine

`Options` can say everything that the [settings files](references.md#settings) can, and more:

```go
engine, err := rap.New(rap.Options{
	NoConfig:    true,
	LookupPaths: []string{"examples/policies"},
	Sources: map[string]rap.Source{
		"acme": {Address: "github.com/acme/infra//access/policies"},
	},
	Resolvers: map[string]rap.Resolver{
		"vault": func(ctx context.Context, pointer string) (string, error) {
			value, ok := store[pointer]
			if !ok {
				return "", errors.New("the store has no such entry")
			}
			return value, nil
		},
	},
})
```

- For the same prefix or scheme the options win over the repository's settings, and those over the user's own. Lookup paths add up.
- With `NoConfig` no settings file is read. Without it, the folder in which your program runs can add sources and resolver commands.
- A resolver function gets the whole pointer. Its value is used as it is. Its error is shown, like the error output of a resolver command: do not put a secret into it.
- `core`, `std`, `env` and `file` are built in. To redefine one is an error of `New`, as is every other wrong option. Only a default version is possible for `std`: `"std": {Version: "v0.0.1"}`.
- `RAP_CACHE_DIR` is only for the command. Set `CacheDir`; a program that others can influence should not use a folder that they can write to.

## Find a policy by its ID

```go
policy, err := engine.FindPolicy(context.Background(), "crm.database")
```

It returns what `Describe` returns. `policy.Reference` is what a binding needs as its `Policy`: a path from the current folder, or a full address with the version. Set `Source.Version` to search a source also for an ID without a version. What is searched, and when an ID is ambiguous: [search by ID](references.md#search-by-id).

## Make bindings in code

`LoadBindings` returns a list of `rap.Binding`. You can make such a list yourself, with the same fields as [in a file](bindings.md#a-binding). `Resolve`, `Seal` and `Fetch` take both kinds, also mixed.

```go
bindings := []rap.Binding{{
	ID:     "crm-database",
	Policy: "./policies/crm-database.yaml",
	Dir:    "examples", // where the path of the policy starts
	Parameters: map[string]any{
		"username": "crm-agent",
		"password": rap.Secret(password),
	},
	Metadata: map[string]any{"envName": "DATABASE_URL"},
}}
```

Send them in a sealed profile:

```go
sealed, err := engine.Seal(ctx, bindings, rap.SealOptions{Recipients: []string{key}})
```

The recipient opens it. `received` is what `Resolve` gives, for `Render` or your own code:

```go
profile, err := rap.Unseal(ctx, []rap.ProfileFile{{Name: "crm.profile.yaml", Data: sealed}},
	rap.UnsealOptions{PrivateKeyFile: keyFile})
if err != nil {
	log.Fatal(err)
}
received, err := rap.ResolveProfile(ctx, rap.ProfileFile{Name: "crm.profile.yaml", Data: profile}, rap.ReadSecrets)
```

If your program has the private key in memory, give it itself. It is never printed, and no error shows it:

```go
profile, err := rap.Unseal(ctx, []rap.ProfileFile{{Name: "crm.profile.yaml", Data: sealed}},
	rap.UnsealOptions{PrivateKey: rap.Secret(privateKey)})
```

To complete a first profile, give it as `Completes`:

```go
second, err := engine.Seal(ctx, []rap.Binding{{
	ID: "crm-database", Policy: "./policies/crm-database.yaml", Dir: "examples",
	Parameters: map[string]any{"password": rap.Secret("made-up-password")},
}}, rap.SealOptions{Recipients: recipients, Completes: files})
```

### Values

- Parameters and metadata take `string`, `bool`, every integer type, `float64`, and slices and maps with string keys of them, such as `[]string`. Everything else is an error, also `[]byte`, `time.Duration` and other named types.
- A string that starts with the scheme of a resolver, such as `env://NAME`, is a [pointer](bindings.md#pointers-and-plain-values), as in a file.
- `rap` copies the maps and slices. It neither changes them nor keeps them.

### Secrets

- `rap.Secret(v)` gives a secret itself in place of a pointer. It is never taken for a pointer, whatever it looks like.
- It is printed as `<secret>` by package `fmt`, by `log/slog`, in JSON and YAML, and in errors.
- It is accepted only for a variable that is secret in the policy, and only as the whole value. For any other variable and in `Metadata` it is an error, as everyone could read it there.
- `rap.Secret` of a map encrypts the names in it too. But `Seal` does not look for them in the readable part, as it does for the values: do not use a secret as a name.
- Numbers must be finite, except in `Metadata`.
- A plain string for a secret variable is an error, as in a file. Only [`core.render.secrets`](policy-reference.md#corerendersecrets) takes one.

### Folders and errors

- A local policy such as `./crm.yaml` and a relative `file://` pointer start in `Dir`, by default the current folder. `LoadBindings` sets it to the folder of the file.
- Errors and warnings name a binding made in code by its ID, such as `binding "crm-database": parameters.password: ...`. Without a valid ID it is its place in the list, such as `bindings[0]`.

A policy cannot be made in code: write it to a file, or use one from Git.

## Decide about risks

`Seal` fails if a secret could reach somebody who must not have it. Set `OnRisk` to decide about each case yourself. It gets one of these:

- `*rap.ReadableSecretError`: a secret is also in a readable field of the profile.
- `*rap.OpenHostError`: a binding adds a secret while [the host for it is still open](profiles.md#rules), or a secret of an earlier profile, as the `sslmode` of a database can be too. It has the fields `Binding`, `Variable`, `Hosts` and `HiddenIn`.

This accepts a readable secret in the parameters of the first binding, such as a user name that is the same as the password, and nowhere else:

```go
options := rap.SealOptions{
	Recipients: []string{key.Recipient().String()},
	OnRisk: func(risk error) bool {
		fmt.Println(risk)
		var readable *rap.ReadableSecretError
		return errors.As(risk, &readable) && readable.Field == "bindings[0].parameters"
	},
}
```

If it returns false for one, `Seal` fails with the error of each refused case. `errors.As` finds it.

## What to use

| To | Use | Command |
| --- | --- | --- |
| Find a policy by its ID and describe it | `Engine.FindPolicy` | `show --id` |
| Describe a policy: ID, title, what is open and fixed | `Engine.Describe` | `show`, `validate` |
| Read bindings from files | `Engine.LoadBindings` | every command with `--bindings` |
| Check bindings without reading secrets | `Engine.Resolve` with `SkipSecrets` | `show`, `validate` |
| Find what is valid but likely wrong | `Warnings`, for resolved bindings and for what `Describe` returns | `validate` |
| Get the values of bindings | `Engine.Resolve` with `ReadSecrets` or `FakeSecrets` | `render` |
| Fill a template | `Engine.Render` | `render` |
| Fill the cache | `Engine.Fetch` with `FetchOptions` | `fetch` |
| Encrypt bindings, or complete a partial profile | `Engine.Seal` | `seal` |
| Open a profile | `Unseal`, then `ResolveProfile` for `Engine.Render` | `unseal`, `render --profile` |
| Check profiles | `CheckProfiles` | `validate --profile` |

## What to know

- Make a new `Engine` for each run. It reads every pointer once and keeps the value.
- `New` looks for the [settings](references.md#settings) of the repository and of the user if `Options.ConfigFile` is empty, as the command does. Name a file to read only that, or set `NoConfig` to read none.
- `Options.DownloadTimeout` limits each download of a version. Default: 5 minutes.
- Warnings of an `Engine`, such as that for [a pointer without a resolver](bindings.md#pointers-and-plain-values), are dropped unless you set `Options.Warn`. `Resolve` does not call `Warnings`; `Seal` does.
- Errors in files are of type `*rap.Error` with file, line, field and reason. For a problem in an argument or option, the file is its name, such as `SealOptions` or `Describe(set)`. Several are joined: `errors.As` gives the first.
- Printing a `Parameter` hides a secret. Its field `Value`, and what `Render` and `Unseal` return, do not.
- The library does not refuse terminals and does not set file modes. That is up to you. `Engine.InputFiles` names settings, policies and files behind pointers that you should not replace with a result.
