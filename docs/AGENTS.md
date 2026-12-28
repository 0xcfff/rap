# docs/ — agent rules

Permanent documentation of the `rap` library and command. Read this file before reading or changing anything in `docs/`.

## Rules

- Ask before every change, except for one that an accepted plan item asks for: adding, editing, moving or deleting. One line is enough: "I plan to add {X} and {Y} lines to {Z} to convey {W}. OK?"
- Only what exists. Wanted work and specs stay in `agentic-streams:product/`.
- Permanent content only. Notes, drafts and working files go to the feature's `delivery/work/` in `agentic-streams:product/features/`. Its documentation drafts are collected there and merged when the feature ends.
- Do not repeat doc comments. A page explains what spans several packages and names the code for the rest.
- `docs/` is an LLM Wiki: find pages through the `INDEX.md` files.
- A step-by-step document is a sequence folder: `OVERVIEW.md` plus `{NN}-{phase-slug}.md`. No `INDEX.md` in it; the parent's index links `OVERVIEW.md`.

## Indexes

- Every folder has an `INDEX.md` with a `# ` heading, one sentence on the folder's purpose, then `## Files` and `## Folders`.
- Entry format: `- [{file.ext}]({file.ext}) — {what is inside}` and `- [{folder}/]({folder}/INDEX.md) — {what it holds}`.
- List every file and direct subfolder. Omit an empty section. Order by reading priority.

## Pages

- One topic per page. Start with a `# ` title and one paragraph on the page's purpose.
- Link with relative paths. Link to sources instead of copying them. Never edit sources.
- File names: lowercase, hyphens.

## On every change

1. Update the folder's `INDEX.md`, and the parent's when a folder is added or removed.
2. Fix every link to a moved or renamed page.
3. Check that every relative link resolves.
4. Append an entry to `LOG.md`: `## [{YYYY-MM-DD}] {add | change | move | delete} | {page}` plus one line on what and why.

Run the full lint (index coverage, links, orphans, contradictions) only when the user asks.

## Structure

A row without a link is a planned folder: create it with its first approved file, then link its `INDEX.md` here.

| Folder | Holds | How to write |
| --- | --- | --- |
| `standards/` (planned) | Rules the work must follow. | [writing-standards.md](ai-agents/writing-standards.md) |
| `decisions/` (planned) | Decision records of every area, one log. | [writing-decisions.md](ai-agents/writing-decisions.md) |
| [engineering/](engineering/INDEX.md) | How the code is designed, checked and released; `architecture/`: packages and seams. | — |
| [user-guides/](user-guides/INDEX.md) | How-tos for users of the command and the library. | Commands and their output must come from real runs. [docs_test.go](../internal/cli/docs_test.go) runs them and says how to write the blocks. |
| [ai-agents/](ai-agents/INDEX.md) | Processes and rules for agents. | — |

## Extending

- Add a folder only for a new kind of document, and only with its first approved file.
- Add the folder here and to `INDEX.md` in the same change.
- When a kind of document needs writing rules, propose a page in `ai-agents/` and link it in the table.
