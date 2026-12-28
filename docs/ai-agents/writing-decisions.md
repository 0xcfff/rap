# Writing decision records

How to write a decision record in `docs/decisions/`: one log, numbering sequence and template for every area (architecture, formats, CLI, security, DevOps, process). Decisions about the product as a whole are recorded in the `agentic-streams` repository, not here. Template: [decision.template.md](templates/decision.template.md).

## Using decisions

- Read `docs/decisions/INDEX.md`. Open the records whose areas match your task.
- When a task conflicts with an accepted record, stop and ask. Do not work around it.

## When

- Write a record for a choice that is hard to reverse (one-way door), or that affects more than one package, area or user flow, or the public API, and has real alternatives.
- Skip a choice that is easy to reverse (two-way door) and stays inside one package.
- Do not write one for library versions, style rules or details of one feature. Those go to `go.mod`, `docs/standards/` or the feature spec in `agentic-streams:product/`.

## How

1. Take the next free number. Name the file `{NNNN}-{imperative-slug}.md`. Never reuse a number.
2. Fill the template; delete unused optional lines and sections. Minimum: frontmatter, Context, the Decision sentence, Consequences; add Evidence and Options considered when they exist. Under 60 lines; link details instead of including them.
3. `areas`: every area whose work must follow the decision, not the author's role. A decision that spans areas is one record with several areas.
4. Rules are optional. Each is one verifiable MUST or MUST NOT statement in one record only; link it from elsewhere. Rules that code can satisfy are checked in code, whatever the areas; the checker reports the rest as needing review. A record without rules is never checked in code.
5. `origin`: the idea or feature ID from `agentic-streams`, not a path.
6. When the decision rests on an assumption or is a trial, set `revisit` (date or event) and add a `Signal:` line to Consequences saying what will be checked. A due `revisit` does not change the status.
7. Set `status: proposed`. Add the index line in the same change: `- [{file}]({file}) — {status} · {areas} · {title}`.

## Accepting

1. `deciders` must be filled, with roles or public handles, not personal names.
2. Ask the user to confirm the decision and its deciders.
3. Only after that confirmation, set `status: accepted` and update the index line.

Set `rejected` for a proposal not taken, `deprecated` for a decision that no longer applies and has no replacement.

## Numbering at merge

When two branches take the same number, the branch merged later takes the next free number, renames its file and fixes its links and index line.

## Changing a decision

- Keep the body of an accepted record. Only `status`, `superseded-by` and meaning-preserving fixes (typos, broken links) may change.
- To change a decision, write a new record with `supersedes: {old}`. In the same change, set the old one to `status: superseded`, `superseded-by: {new}`, and update both index lines.

## Leave out

Procedures, specs, designs and code (link them), meeting history, amendment logs, secrets, personal data.

Sources: [MADR](https://adr.github.io/madr/), [Nygard](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions), [Y-statements](https://github.com/joelparkerhenderson/architecture-decision-record), [DACI](https://www.atlassian.com/team-playbook/plays/daci), [GitLab SPADE](https://handbook.gitlab.com/handbook/leadership/making-decisions/).
