# Packages and seams

Where a piece of code belongs, which package may import which, and where a part can be replaced in tests or by a later implementation. The doc comments in the code hold the details.

## Dependencies

An arrow means "imports". `internal/diag` is left out: `rap` and every package in `internal/` import it, and it imports none of them.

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
  policy --> document
  render --> document
  render --> policy
  resolve --> document
```

`internal/policy` and `internal/resolve` do not know each other; package `rap` connects them. Apart from `internal/diag`, `internal/cli` reaches the other packages only through `rap`, so everything the command does is available to users of the library.

## Responsibilities

| Package | Decides | Leaves to others |
| --- | --- | --- |
| `rap` | How the parts are connected; whether secrets are read, made up or skipped (`Secrets`); where a relative resolver command starts; checks across all bindings of a run. | The work itself. |
| `internal/cli` | Arguments, the text that `show` prints, how output files are written, exit codes. | Process streams and terminal detection: `cmd/rap` passes them in. |
| `internal/document` | What can be checked by looking at one file. | Anything that needs the parent policy: `internal/policy`. |
| `internal/policy` | What a chain of policies fixes, seals and passes on; core policies. | Finding policy files (`Loader`) and reading secrets (`Pointers`). |
| `internal/resolve` | How a pointer is read. | When it is read: package `rap`. |
| `internal/render` | What a template can see and call. | Reading files: package `rap`. |
| `internal/sopsfile` | The SOPS form of a profile: what is encrypted, for which kinds of keys. | Encryption and checksum: the SOPS library. What a profile means: package `rap`. |
| `internal/diag` | The form of errors about users' files. | — |

## Seams

| Seam | Purpose |
| --- | --- |
| `policy.Loader` | Finds policies that are not built in. `LocalLoader` is the implementation for local paths, `CarriedLoader` the one for policies inside a profile. |
| `policy.Pointers` | Gives the evaluator the values behind pointers. Package `rap` implements it on top of `resolve.Registry`; the implementation decides whether anything is read. For a value that is not read it returns a `policy.StandIn`. |
| `rap.Options.LookupEnv` | Replaces the process environment for `env://` pointers. |
| `rap.Options.Warn` | Receives what is not an error but may be a mistake, such as an empty secret in a profile. The command prints it to stderr. |
| `cli.Invocation` | Arguments, streams and terminal detection of one run, so tests run the command in-process. |

Specs that cover behaviour across packages use one of two seams: the public package `rap`, or the command run in-process through `cli.Run`. The specs inside a package cover its details.

## Values that are not read

`validate`, `show` and `--fake-secrets` read no pointer. The evaluator marks what a stand-in feeds, also as part of a text, and leaves it out of every check of content; `internal/render` does the same when it compares placeholders. A new check has to do this too: in `internal/policy/core.go`, use `checkKnown` or `canCheck`. A run that reads the values checks all of them.

## Profiles

- `Unseal`, `CheckProfiles` and `ResolveProfile` are functions, not methods of `Engine`: without one they cannot reach a resolver, a setting or a policy outside the profile. `policy.Filled` carries values that were read before, and nothing looks for pointers in them.
- Only the SOPS packages for the tree, the cipher and age are used. Those for YAML files and key services contain the clients of all cloud providers and would let a received file choose a server to connect to. `internal/sopsfile` reads and writes the field `sops` itself; specs compare it with the `sops` program.
- The SOPS checksum leaves out field names, types and everything empty. Two checks close part of that: a complete binding must have every parameter of its core policy, and a secret is always one encrypted text. A secret that is not text is written as YAML inside a text, marked with `encoding: yaml`.
- The SOPS checksum also leaves out the recipients. A changed first profile could make the second party seal for somebody else, which only signatures can prevent. `Seal` therefore prints the recipients that it takes from a profile, and warns when they are not those that the caller gave; the given ones are used.
- Package `sops` imports its package `audit`, which reads `/etc/sops/audit.yaml` when the program starts, for every command. If the file names PostgreSQL databases, `rap` connects to them and ends when that fails. The cipher needs package `sops`, so this cannot be avoided without a copy of SOPS.
- A partial binding names its policy by the address in `policies`. That is repository, path and commit for Git; a local policy is called by its file name.

## Errors

- `diag.Error` carries file, line, field and reason. `diag.Source` travels with every document, so later stages can report the right field without knowing about YAML. The library exports the type as `rap.Error`.
- Several problems are joined with `errors.Join`.
- `policy.Parameter` prints a secret as `<secret>` with every verb of package `fmt`.
