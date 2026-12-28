# Writing standards

How to write and use a standard in `docs/standards/`: rules the work must follow, readable by people and agents. Template: [standard.template.md](templates/standard.template.md).

## Using standards

Read `docs/standards/INDEX.md`. Open only the standards whose `applies-to` globs match the files you touch.

## Writing a standard

1. One standard per page, under 150 lines (about 10-20 rules). Split a longer page.
2. Give each rule the next free ID, `{PREFIX}-{NNN}`. Never renumber or reuse an ID.
3. One testable behaviour per rule, starting with an uppercase RFC 2119 keyword. Split rules joined by "and".
4. Replace vague words ("appropriate", "clean", "where possible") with values, names or commands.
5. Pair each MUST NOT with the allowed alternative.
6. Add a one-line Why to every MUST.
7. Add one good and one bad example of 3-10 lines for rules that touch code.
8. Name the Check: linter rule, CI job, or review. Do not restate what a linter already enforces; point to the linter.
9. Search existing standards for overlap or conflict. Link the existing rule by ID instead of repeating it.
10. Move a superseded rule to "Deprecated rules" with the date and the replacement ID.
11. Add or update the index line in the same change: `- [{file}]({file}) — {PREFIX} · use when {trigger} · applies to {globs} · enforced by {checks}`.

Sources: [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174), [Zalando API guidelines](https://opensource.zalando.com/restful-api-guidelines/), [Anthropic skill best practices](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices).
