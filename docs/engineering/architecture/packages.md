# Packages and seams

Where a piece of code belongs, which package may import which, and where a part can be replaced in tests or by a later implementation. The doc comments in the code hold the details.

## Dependencies

An arrow means "imports". `internal/diag` is left out: `rap` and every package in `internal/` except `internal/git` and `internal/sopsfile` import it, and it imports none of them. So is `internal/paths`, for `rap`, `internal/cli`, `internal/document` and `internal/source`. `internal/gittest` and `internal/sopscompat` are only for specs.

```mermaid
flowchart TD
  main[cmd/rap] --> cli[internal/cli]
  cli --> rap[rap, public]
  rap --> document[internal/document]
  rap --> policy[internal/policy]
  rap --> render[internal/render]
  rap --> resolve[internal/resolve]
  rap --> sopsfile[internal/sopsfile]
  sopsfile --> document
  rap --> source[internal/source]
  rap --> git[internal/git]
  source --> git
  source --> policy
  source --> document
  policy --> document
  render --> document
  render --> policy
  resolve --> document
```

`internal/policy` and `internal/resolve` do not know each other; package `rap` connects them. Apart from `internal/diag` and `internal/paths`, `internal/cli` reaches the other packages only through `rap`, so everything the command does is available to users of the library.

## Responsibilities

| Package | Decides | Leaves to others |
| --- | --- | --- |
| `rap` | How the parts are connected; whether secrets are read, made up or skipped (`Secrets`); which options and settings files count and where a relative path in them starts; whether an ID is found, missing or ambiguous (`find.go`); checks across all bindings of a run. | The work itself. |
| `internal/cli` | Arguments, the text that `show` prints, how output files are written, exit codes. | Process streams and terminal detection: `cmd/rap` passes them in. |
| `internal/document` | What can be checked by looking at one file. | Anything that needs the parent policy: `internal/policy`. |
| `internal/policy` | What a chain of policies fixes, seals and passes on; core policies. | Finding policy files (`Loader`) and reading secrets (`Pointers`). |
| `internal/source` | What a reference means: local, full address or short name, and what a policy in a repository may refer to; which files of the sources have an ID (`search.go`). The only place that reads names from other people's files as addresses, so it checks every part. | Downloads and versions: `internal/git`. |
| `internal/git` | How `git` is run, what is a valid version, what is in the cache. | Which file is asked for. |
| `internal/resolve` | How a pointer is read. | When it is read: package `rap`. |
| `internal/render` | What a template can see and call. | Reading files: package `rap`. |
| `internal/sopsfile` | The SOPS form of a profile: what is encrypted, for which kinds of keys. | Age keys: the SOPS library. What a profile means: package `rap`. |
| `internal/paths` | What a relative path means: always from the real current folder, never from `$PWD`, which can lead through links. Use it in place of `filepath.Abs` and `os.Getwd`. Which names count as YAML files. | What the path is for. |
| `internal/diag` | The form of errors about users' files. | — |

## Seams

| Seam | Purpose |
| --- | --- |
| `policy.Loader` | Finds policies that are not built in. `source.Loader` is the implementation for every form of reference; it leaves local paths to `LocalLoader`. `CarriedLoader` finds only the policies inside a profile. |
| `policy.Pointers` | Gives the evaluator the values behind pointers. Package `rap` implements it on top of `resolve.Registry`; the implementation decides whether anything is read. For a value that is not read it returns a `policy.StandIn`. |
| `rap.Options.LookupEnv` | Replaces the process environment for `env://` pointers. |
| `rap.Options.Resolvers` | Functions that read pointers, next to the commands of the settings. |
| `rap.Options.NoConfig` | No settings file is read. |
| `rap.Options.CacheDir`, `GitEnv` | Another cache folder and more environment variables for `git`. Specs redirect `https://` to temporary repositories with them; `internal/gittest` makes both. Specs of the command set the process environment instead. |
| `rap.Options.Warn` | Receives what is not an error but may be a mistake, such as an empty secret in a profile, a folder without bindings or a secret that looks like a pointer without a resolver. `rap.Warnings` and `CheckProfiles` return theirs instead. The command prints it to stderr. |
| `rap.SealOptions.OnRisk` | Decides about each secret that is also in a readable field (`ReadableSecretError`) and each host that is open, or hidden in an earlier profile, while a secret for it is added (`OpenHostError`). Without it, `Seal` fails. `--force` accepts all and prints them. |
| `cli.Invocation` | Arguments, streams and terminal detection of one run, so tests run the command in-process. |

Specs that cover behaviour across packages use one of two seams: the public package `rap`, or the command run in-process through `cli.Run`. The specs inside a package cover its details.

## Repositories

- Nothing is checked out. `internal/git` reads files from the object database, so hooks, filters, LFS, submodules and symbolic links of a repository do nothing. Keep it so: a new way to read files must not write a work tree.
- A cache entry is one commit in a bare repository of its own. It is made in `tmp/`, moved into place when complete, and never changed. This is why parallel runs need no lock.
- The commit of a tag is stored beside it and asked for again only by `Fetch`.
- A download has a time limit. `git` runs in a session of its own, so its children end with it; on Windows only `git` itself is ended.
- `git` runs without a terminal and with a list of allowed transports. Its error output is shown without URLs, as a redirect in the user's setup can hold credentials.

## Search by ID

- The search never hides a possible second policy with the ID. `source.Loader.Find` reports what it has not seen in `Result.Unsearched`, `Unversioned` and `Unseen`, and `FindPolicy` makes a warning or a part of the error of it. A new reason to skip something belongs there too.
- `document.PolicyIDs` reads only the IDs in files of other people, so a mistake elsewhere in a file matters only if it is the one looked for.
- The address of `std` is only in `internal/source`. Settings and options can give it a default version, and `document.Std` marks the one prefix without an address. `expand` never looks at default versions: a reference without a version stays an error.
- `Find` also searches a source that another settings file has replaced. Otherwise the settings of a repository could make a policy of the user disappear and offer one with the same ID. The doc comment has the exceptions; `Result.Replaced` reports the one for another version.
- `std` is left out of the warnings for an ID that does not start with `std.`. `go test ./policies` makes sure that the ID of each of its policies does, and its default version is a tag, which nobody else can make. Keep both.
- `git.NoVersionError` tells "the repository does not have this tag" from "nobody knows". Only the first lets a search skip a source without a word.
- The cache is trusted. `cacheDir` is therefore refused in every settings file except the user's own.

## Bindings in code

- `rap.Binding` is the only form of a binding in the public package. `Engine.LoadBindings` makes it from files, `documents` in `bindings.go` checks and copies it for the other packages. Everything after that is the same for both.
- `document.SecretValue` holds a secret given in code behind a function, because `fmt` prints the unexported fields of a struct that contains it. The evaluator takes it as a pointer that is resolved already: it asks `policy.Pointers` whether to use the value or a stand-in.
- `diag.Source.InCode` marks a binding without a file. Its `File` is then `binding "{id}"`; a message that says where a binding is has to look at the mark.

## Values in a part of a host or path

`fill.go` in `internal/policy` limits what a variable can put into a part of a host or path. `value.substitute` notes the name, the text and the place of each such value, and whether it is a default of the policy that has the text, and `corePolicy.check` looks at them wherever a binding is evaluated, so also for a profile. A new parameter with a host or path needs its line in `checkFills`. The error names the variable and never the value.

## Numbers

`number.go` in `internal/document` decides what a number is, for YAML files and for text from pointers and `--set`: decimal and without a change. `diag.Source.Written` keeps how a file writes a number, so that `checkReadable` in `seal.go` finds a secret in it. A new place where numbers come in has to use both.

## Values that are not read

`validate`, `show` and `--fake-secrets` read no pointer. The evaluator marks what a stand-in feeds, also as part of a text, and leaves it out of every check of content. A new check has to do this too: in `internal/policy/core.go`, use `checkKnown` or `canCheck`. A run that reads the values checks all of them.

The text `<token>` in a path is the only placeholder in a value. `place.go` in `internal/policy` holds everything about it: the check of `in[].path`, its relation to `paths`, and the comparison of paths for `Warnings`. No package puts the token there; that is up to the reader of a rendered file. `rules.go` in `internal/cli` knows the text too, but only replaces it with the name of the token for what `show` prints.

`policy.Warnings` compares bindings only by what is known without reading. `Seal` therefore evaluates every binding once more with `SkipSecrets`: a warning cannot show a value that was read, and `validate` and `seal` give the same ones. The defaults of a partial binding do not count, as somebody can still replace them.

## What show prints

`show` builds its rules in `rules.go` of `internal/cli` from what the library gives: `Description` and `ResolvedBinding` have the parameters of the core policy with `{{ .name }}` for each open variable. A parameter that is missing there is the open variable of its own name. There is no public renderer; the layout can change.

- A new core policy, or a new field of one, needs its form in `rules.go`. What is fixed and not visible in the request goes on a line below it.
- The addresses must not be narrower than `paths`, which is what a template gets.
- Every line goes through `printable`, as policies and names can come from others.

## Profiles

- `Unseal`, `CheckProfiles` and `ResolveProfile` are functions, not methods of `Engine`: without one they cannot reach a resolver, a setting or a policy outside the profile. `policy.Filled` carries values that were read before, and nothing looks for pointers in them.
- Of SOPS only the package for age keys is used. The others contain the clients of all cloud providers, and those for key services would let a received file choose a server to connect to. `internal/sopsfile` has its own cipher, checksum and field `sops`; `internal/sopscompat` compares it with the `sops` program: [sops-compatibility.md](../sops-compatibility.md).
- The SOPS checksum leaves out field names, types and everything empty. Two checks close part of that: a complete binding must have every parameter of its core policy, and a secret is always one encrypted text. A secret that is not text is written as YAML inside a text, marked with `encoding: yaml`.
- The SOPS checksum also leaves out the recipients. A changed first profile could make the second party seal for somebody else, which only signatures can prevent. `Seal` always uses those of the first profile. It fails if the caller gave others, and prints them if the caller gave none.
- `Seal` is lenient with bindings that repeat what a first profile has: they are left out before anything is read. `Unseal` and `CheckProfiles` are strict, as a file from `Seal` never repeats anything.
- A partial binding names its policy by the address in `policies`. That is repository, path and commit for Git; a local policy is called by its file name.
- `Seal` compares the policies in a first profile with those that the second party's bindings name, and never loads an address that only the profile names: that would let the profile choose a server to connect to. If two versions differ, `policy.Evaluator.Outline` evaluates both with the same values, and `checkPolicy` in `compare.go` compares the targets. What is secret, behind a pointer or open stays an expression there, so nothing is read before the comparison and its messages can be shown. The targets are compared once without and once with defaults: a default that is not final yet counts as open.
- `Outline.HostVars` says which variables are a part of a host or port, and `SSLModeVars` the same for `sslmode`. Four functions use them for what comes from values and not from a policy: `openHosts` in `seal.go` for one that has no value yet or is a secret of an earlier profile, `stillOpen` in `complete.go` to leave to `openHosts` what that reports, `targetConflicts` in `compare.go` for one that both parties give, and `warnOfTarget` there for one that only an earlier profile gives. `UseVars` has the variables in paths, query names and the database, for which `openHosts` only warns.
- A first profile is not trusted. Everything in it that decides where a later secret goes is readable, or `Seal` asks `OnRisk`. `EvaluateFilled` therefore refuses a secret for a variable that is none, except in a complete binding: there a readable parameter of the core policy becomes secret if a secret went into it. A new core policy with another way to choose the server has to be added to `Outline`.

## Errors

- `diag.Error` carries file, line, field and reason. `diag.Source` travels with every document, so later stages can report the right field without knowing about YAML. The library exports the type as `rap.Error`.
- The library names its own options and arguments in errors, never a flag: `SealOptions`, `Describe(set)`. `flagNames` in `internal/cli/cli.go` replaces them by the flags of the command.
- Several problems are joined with `errors.Join`.
- `policy.Parameter` prints a secret as `<secret>` with every verb of package `fmt`.
- `show` prints the expression of a secret parameter, `<account>.<key>` for `{{ .account }}.{{ .key }}`, only while `Parameter.Expression` is set. The evaluator marks what is written under `parameters` in a policy; everything else, such as a default or a value from `--set` or a binding, has no mark and hides the whole parameter. A new way to make a value is therefore hidden until it is marked.
