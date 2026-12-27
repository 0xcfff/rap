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
| `internal/diag` | The form of errors about users' files. | — |

## Seams

| Seam | Purpose |
| --- | --- |
| `policy.Loader` | Finds policies that are not built in. `LocalLoader` is the implementation for local paths. |
| `policy.Pointers` | Gives the evaluator the values behind pointers. Package `rap` implements it on top of `resolve.Registry`; the implementation decides whether anything is read. For a value that is not read it returns a `policy.StandIn`. |
| `rap.Options.LookupEnv` | Replaces the process environment for `env://` pointers. |
| `rap.Options.Warn` | Receives what is not an error but may be a mistake. The command prints it to stderr. |
| `cli.Invocation` | Arguments, streams and terminal detection of one run, so tests run the command in-process. |

Specs that cover behaviour across packages use one of two seams: the public package `rap`, or the command run in-process through `cli.Run`. The specs inside a package cover its details.

## Values that are not read

`validate`, `show` and `--fake-secrets` read no pointer. The evaluator marks what a stand-in feeds, also as part of a text, and leaves it out of every check of content; `internal/render` does the same when it compares placeholders. A new check has to do this too: in `internal/policy/core.go`, use `checkKnown` or `canCheck`. A run that reads the values checks all of them.

## Errors

- `diag.Error` carries file, line, field and reason. `diag.Source` travels with every document, so later stages can report the right field without knowing about YAML. The library exports the type as `rap.Error`.
- Several problems are joined with `errors.Join`.
- `policy.Parameter` prints a secret as `<secret>` with every verb of package `fmt`.
