# docs — log

Append-only. One entry per change, newest last.

## [2026-12-27] add | docs/

Set up as an LLM Wiki with the engineering layout; `standards/`, `decisions/` and `user-guides/` are planned.

## [2026-12-27] add | ai-agents/

Pages and templates for writing standards and decision records, adapted from the `agentic-streams` repository.

## [2026-12-27] add | engineering/architecture/packages.md

Packages, their dependencies and seams, so that new code lands in the right place.

## [2026-12-27] change | engineering/architecture/packages.md

All parts of the command exist now; added stand-ins for values that are not read, warnings, and the two seams for specs across packages.

## [2026-12-27] change | engineering/architecture/packages.md

Corrected which packages import `internal/diag`.

## [2026-12-27] change | engineering/architecture/packages.md

Removed the seam for warnings: a folder without bindings is an error now, and nothing else used it.

## [2026-12-27] change | engineering/architecture/packages.md

Added `internal/sopsfile`, the loader for carried policies, and how profiles are kept apart from resolvers and what the SOPS checksum leaves open. The seam for warnings is back: sealing uses it.

## [2026-12-27] change | engineering/architecture/packages.md

Policies and templates from Git: packages `internal/source` and `internal/git`, the cache, and the seams for specs.

## [2026-12-27] add | engineering/ci-and-releases.md

What CI checks and how releases work.

## [2026-12-27] add | user-guides/

Guides for users: first example, policies, bindings, references, templates, profiles, commands and the Go library. A spec runs their commands, so that they stay true.

## [2026-12-27] change | engineering/architecture/packages.md

Added late, for a39b40c: the SOPS checksum leaves out the recipients, and package `sops` reads `/etc/sops/audit.yaml`.

## [2026-12-27] change | engineering/architecture/packages.md

Added late, for 25b2f2c: removed the placeholder, which no package compares any more.

## [2026-12-27] change | engineering/architecture/packages.md

Added late, for 281ecbb: when `show` prints the expression of a secret parameter.

## [2026-12-27] change | engineering/architecture/packages.md

How `Seal` compares the policies in a profile, and why it never downloads from an address that only the profile names.

## [2026-12-27] change | user-guides/

Follows the command: warnings for policies that were not compared, `fetch --offline`, open variables with a default in `show --bindings`, input files are never replaced, unknown references are hidden, white space around repeated secrets.

## [2026-12-27] change | INDEX.md, AGENTS.md, engineering/INDEX.md

`engineering/` also says how the code is checked and released.

## [2026-12-27] change | user-guides/bindings.md

A folder or list without bindings gives a warning, no error.

## [2026-12-27] change | user-guides/policy-reference.md, templates.md

`host` of `core.db.postgres` takes socket folders and lists too; how the connection string looks for them.

## [2026-12-27] change | user-guides/, engineering/architecture/packages.md

Settings of the repository in `.rap/config.yaml` and of the user in `rap/config.yaml`, in place of `rap.yaml`.

## [2026-12-27] change | user-guides/references.md, library.md, engineering/architecture/packages.md

Downloads have a time limit.

## [2026-12-27] change | user-guides/commands.md, references.md

`fetch` refuses `--offline`; `validate --offline` checks the cache.

## [2026-12-27] change | user-guides/, engineering/architecture/packages.md

What `validate` and `seal` warn of: unused variables in every policy of a chain, bindings for the same request, empty `core.render.secrets`.

## [2026-12-27] change | user-guides/profiles.md

Only the first file of a chain holds policies.

## [2026-12-27] change | user-guides/profiles.md, commands.md, engineering/architecture/packages.md

`seal --profile` takes the recipients from the first file; `-r` and `-R` only check them.

## [2026-12-27] change | user-guides/profiles.md, commands.md, engineering/architecture/packages.md

`seal --profile` leaves out what the profile has already, so that several parties can use the same bindings.

## [2026-12-27] change | user-guides/profiles.md, engineering/architecture/packages.md

The second party must have the policy; two versions are compared by the hosts that get the secrets. Ways that are left to redirect a secret.

## [2026-12-27] change | user-guides/profiles.md, commands.md, library.md, engineering/architecture/packages.md

`seal --force` and `SealOptions.OnReadableSecret` for a secret that is also in a readable field.

## [2026-12-27] change | user-guides/bindings.md, commands.md, library.md, engineering/architecture/packages.md

A warning for a secret in `core.render.secrets` that looks like a pointer without a resolver.

## [2026-12-27] add | engineering/sops-compatibility.md

What the suite with the real `sops` program guarantees, its limits, and what to do when it fails. `ci-and-releases.md` names its job.

## [2026-12-27] change | engineering/architecture/packages.md

Only the age package of SOPS is left; the audit package is no longer part of `rap`.

## [2026-12-27] change | user-guides/commands.md, library.md, profiles.md

`rap` no longer reads `/etc/sops/audit.yaml`; `sops decrypt` needs `--output-type json` for some texts.

## [2026-12-28] change | user-guides/policies.md, templates.md, profiles.md, commands.md, engineering/sops-compatibility.md

Every policy has an `id` and can have a `title`; templates and profiles have both. A limit for files by `sops` with the text `<<`.

## [2026-12-28] change | user-guides/library.md, engineering/architecture/packages.md

Bindings can be made in code, with `rap.Secret` for secrets; `Resolve`, `Seal` and `Fetch` take a list instead of paths.

## [2026-12-28] change | user-guides/profiles.md, engineering/architecture/packages.md

`seal --profile` refuses a value that gives other hosts than the final one, and warns if values of the first party decide where the secrets go.

## [2026-12-28] change | user-guides/{profiles,commands,library}.md, engineering/architecture/packages.md

`seal` refuses a secret for a host that is still open, unless `--force` is given; `SealOptions.OnRisk` replaces `OnReadableSecret`.

## [2026-12-28] change | user-guides/profiles.md, engineering/sops-compatibility.md

What plain `sops decrypt` writes wrong, and the decision to leave and document it.

## [2026-12-28] add | user-guides/library-overview.md

The public API on one page: concepts, functions, one example.

## [2026-12-28] change | user-guides/library-overview.md, library.md

`Engine.FindPolicy` and how to see what a policy expects.

## [2026-12-28] change | user-guides/{policy-reference,getting-started,bindings}.md, engineering/sops-compatibility.md, engineering/architecture/packages.md

A place in the path can be exact, such as `/bot<token>/*`; how it relates to `paths`.

## [2026-12-28] change | user-guides/{commands,policies,policy-reference,bindings,references,getting-started}.md, engineering/architecture/packages.md

`rap show` prints inputs with flags and each rule as a request.

## [2026-12-28] change | user-guides/{library-overview,library,references,commands}.md, engineering/architecture/packages.md

Options for lookup paths, sources and resolver functions; `FindPolicy` searches all of them; the cache folder can be set.

## [2026-12-28] change | user-guides/{references,library}.md, engineering/architecture/packages.md

`std` can get a default version for the search by ID, in the settings and in `Options.Sources`.

## [2026-12-28] change | user-guides/{references,commands,library}.md

`rap show --id` searches a policy by its ID, so lookup paths and default versions serve the command too.

## [2026-12-28] change | user-guides/{policies,policy-reference}.md, engineering/architecture/packages.md

A variable that fills only a part of a host or path cannot add another host, port, part of a path or wildcard.

## [2026-12-28] change | user-guides/references.md, engineering/architecture/packages.md

The search by ID covers replaced sources and names those that were not searched; the default version of `std` is a tag; commits can come from forks.

## [2026-12-28] change | user-guides/{commands,bindings,policies,library,library-overview}.md, engineering/architecture/packages.md

What `validate` compares, what `show` prints for wide `paths`, `fetch` with a missing local template; the package `internal/paths`; who knows `<token>`.

## [2026-12-28] change | engineering/sops-compatibility.md

How a file is judged: `sops` must make of it what it makes of the document without encryption, no longer what it makes of its own file; the names that `sops` changes in its own files.

## [2026-12-28] change | engineering/sops-compatibility.md

Every sentence compared with the specs: what cannot be opened from files by `sops`, where readable texts break them, and the new cases for code, forced seals and merged chains.

## [2026-12-28] change | user-guides/{profiles,commands,library}.md, engineering/architecture/packages.md

What a first profile can hide from the second party: hosts and `sslmode` that are secret are refused like open ones; all cases in which `seal --profile` fails; `openHosts` uses `Outline.HostVars` too.

## [2026-12-28] change | user-guides/{bindings,profiles}.md

A number that would change is refused; `seal` finds a secret number in every way to write it.

## [2026-12-28] change | user-guides/{library,library-overview}.md, engineering/architecture/packages.md

`UnsealOptions.PrivateKey` and `FetchOptions`; errors of the library name its options, the command replaces them by its flags.

## [2026-12-28] change | user-guides/references.md

The message about a version that is not in the cache names no flag of the command, as the library gives it too.

## [2026-12-28] change | user-guides/{library,library-overview,policy-reference,references}.md

0.0.1 is the first version of the `std` policies.

## [2026-12-28] change | user-guides/{policies,policy-reference,bindings,profiles,references,library,commands}.md, engineering/sops-compatibility.md, engineering/architecture/packages.md

The findings of the last code review: numbers only in decimal form, empty values and dots in a part of a host or path, names of databases, more warnings for the second party and for another default version, secret numbers in other notations.
