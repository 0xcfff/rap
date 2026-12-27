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
