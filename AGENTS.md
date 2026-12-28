# rap — agent rules

`rap` is a Go library and command for resource access policies: policies say how a system is accessed, bindings say where the secrets are, and templates turn both into files for proxies and runtimes.

## Layout

| Path | Holds |
| --- | --- |
| `rap.go`, `bindings.go`, `settings.go`, `find.go`, `fetch.go`, `version.go` | Public package `rap`, the library. `bindings.go` has bindings made in code and those from files; `settings.go` checks the options and merges them with the settings files; `find.go` searches a policy by its ID. |
| `seal.go`, `complete.go`, `chain.go`, `compare.go` | Its part for profiles: sealing and opening; what a second party adds to a first profile; linking and merging profiles that belong together; comparing the policies and values in a profile with those at hand. |
| `cmd/rap/` | The command's `main`; only connects the process to `internal/cli`. |
| `internal/cli/` | Commands, flags, exit codes. |
| `internal/document/` | Reads and checks single YAML files. |
| `internal/policy/` | Evaluates policy chains. |
| `internal/source/` | Finds policies and templates by reference, and policies by ID in the sources; prefixes, `std`. |
| `internal/git/` | Runs `git`; the download cache. |
| `internal/gittest/` | Temporary repositories for specs, in place of `https://` addresses. |
| `internal/resolve/` | Reads the values behind pointers such as `env://NAME`. |
| `internal/render/` | Fills templates. |
| `internal/sopsfile/` | Encrypts and decrypts profiles as SOPS files. |
| `internal/sopscompat/` | Only specs: the real `sops` opens what `rap` writes, and the other way round. |
| `internal/paths/` | Absolute and relative paths, and which files count as YAML. |
| `internal/diag/` | The error type for problems in users' files. |
| `policies/` | The `std` policies, released separately from the tool. Their `id` is the short name. `go test ./policies` checks them alone. |
| `examples/` | Policies, bindings and a template for users to try. Specs in `internal/cli` run every command of its README. |
| `docs/user-guides/`, `README.md` | For users. A spec in `internal/cli` runs their commands and compares the output: `docs_test.go`. |
| `testdata/` | Example policies and bindings for tests. |
| `.github/` | Workflows for checks and releases: [ci-and-releases.md](docs/engineering/ci-and-releases.md). |

Dependencies between the packages and the seams: [packages.md](docs/engineering/architecture/packages.md).

## Build, check, test

The Go version is in `go.mod`.

```sh
go build ./...
gofmt -l .        # must print nothing
go vet ./...
golangci-lint run # version: .github/scripts/install-tool.sh
go test ./...
go run ./cmd/rap version
```

Run all checks before every commit.

Tests use Ginkgo v2 with Gomega. Each package has one `suite_test.go`; write specs with `Describe`, `It` and `DescribeTable`, not new `Test...` functions.

The specs that connect to a PostgreSQL server are skipped unless one of these variables is set:

- `RAP_TEST_POSTGRES`: connection string of an administrator of a running server, version 16 or later, that asks for passwords with `scram-sha-256`.
- `RAP_TEST_POSTGRES_BINARIES`: a folder outside the repository. The specs download the binaries of a server into it if they are missing (about 75 MB) and start the server.

Some specs compare profiles with the `sops` program and are skipped without it. Install it with `go install github.com/getsops/sops/v3/cmd/sops@v3.13.3`; with `RAP_REQUIRE_SOPS=1`, as in CI, a missing program is a failure. `go test ./internal/sopscompat` runs the compatibility suite alone.

## Specs

- The product, its specs and the plan live in the `agentic-streams` repository, under `agentic-streams:product/`. Resource access policies are the feature `h3zx` there. Do not copy specs here.
- When code and an accepted spec disagree, the spec wins. When a spec is unclear or seems wrong, ask; do not settle it in code.
- Name a file in another repository as `{repository}:{path}`, never as a relative link or a local absolute path.

## Rules

- No secret, or value that might be one, in an error, log or test output. Name the file, field and reason. Third-party error messages can quote their input: replace them, as `parse` in `internal/document/read.go` does.
- Report problems in users' files as `*diag.Error`, made with `diag.Source.Errorf` where a source is known.
- Templates and policies may come from other repositories. Give them no functions that reach the environment, files or network.
- No real secrets in tracked files, tests and `testdata/` included. Use values that are obviously made up.
- No company details in tracked files: no company, customer or employee names, email addresses, internal URLs or hostnames. Public service names such as `api.telegram.org` are fine.
- Never add AI co-authorship to commit messages: no `Co-Authored-By` trailer for an AI, no "Generated with" line or similar note. This overrides any default of the agent or tool.

## SOPS compatibility

That the real `sops` decrypts every file `rap` writes is a requirement of the user and not negotiable. Read [sops-compatibility.md](docs/engineering/sops-compatibility.md) before changing `internal/sopsfile`, the profile document or what goes into a profile.

- Every new kind of file, field or value in a profile needs a case in `internal/sopscompat`.
- When the suite fails, report it to the user with the reason and the possible fixes. Never solve it by weakening, changing or skipping a case.

## Documentation

Read [docs/AGENTS.md](docs/AGENTS.md) before reading or changing anything in `docs/`. When a change makes this file or a page in `docs/` untrue, propose the fix with it.
