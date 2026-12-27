# Continuous integration and releases

What GitHub Actions checks, how the tool and the `std` policies are released, and how to keep the workflows safe. The workflows are in [.github/workflows/](../../.github/workflows/), and the scripts they run, which also run locally on Linux, in [.github/scripts/](../../.github/scripts/).

## Workflows

| Workflow | Starts on | Does |
| --- | --- | --- |
| `ci.yml` | pull requests, pushes to `main`, and as a part of `release.yml` | Four jobs at the same time: `lint` (gofmt, vet, `go mod tidy -diff`, golangci-lint), `test`, `sops-compatibility`, and `build` for all released systems. |
| `release.yml` | tags `v…` | Checks the tag, runs `ci.yml` and builds, then publishes a GitHub release. |
| `policies.yml` | tags `policies/…` | Checks the tag and tests the `std` policies. Publishes nothing: the tag is the release. |

## Tests in CI

No spec may be skipped in CI. `test` provides PostgreSQL as a service and an installed `sops`; `test.sh` reads the report of every package and fails for a skipped or pending spec. A new spec that needs another program therefore needs it installed in `ci.yml` too.

`sops-compatibility` proves with the real `sops` that it opens what `rap` writes: [sops-compatibility.md](sops-compatibility.md). It has more random files than `test`, and a failure explains itself in the summary of the run.

## Release the tool

Push a tag `vX.Y.Z` on a commit of `main`. A version with a suffix, such as `v1.2.0-rc.1`, becomes a prerelease. The release has one binary for each of Linux, macOS and Windows on amd64 and arm64, and `checksums.txt`. The build sets the version that `rap version` shows and fails if the binary shows another one.

If a job fails, nothing is published. Run the failed jobs again if the cause was outside the repository. Otherwise fix it and use a new version: the Go module proxy may have stored the old one.

## Release the policies

Run `go test ./policies`, then push a tag `policies/vX.Y.Z`. Users can load the policies as soon as the tag exists, so a failed run does not hold them back: fix the problem and release a new version.

Push at most three tags at once. GitHub starts no workflow for more.

## Rules for the workflows

- Pin every action to a full commit ID, with its version as a comment, and the service image to a digest.
- Install a program with `install-tool.sh`, which checks its SHA-256. The version of `sops` there is the one in `go.mod`.
- Start from `permissions: {}` and give each job what it needs. Only `publish` may write, and it runs no code of the repository.
- Do not use `pull_request_target`. Pass names of branches and tags to scripts through `env`, never as an expression inside `run`.
- Released binaries are built without a cache.

[.golangci.yml](../../.golangci.yml) turns on linters that find mistakes, not style. Silence a single finding with `//nolint:{linter} // {reason}`; both parts are required.
