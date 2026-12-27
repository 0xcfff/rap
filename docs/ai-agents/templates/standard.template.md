---
id: {PREFIX}
title: {Standard name}
applies-to: ["{glob}"]
status: {draft | active | deprecated}
owner: {team or role}
updated: {YYYY-MM-DD}
---
# {Standard name}

Scope: {what this covers}. Not covered: {what is out of scope; link the standard that covers it}.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

## Rules

### {PREFIX}-001 MUST {one testable behaviour}

Why: {one line}
Check: {linter rule | CI job | review}

```{lang}
// Good
{3-10 lines}
// Bad
{3-10 lines}
```

### {PREFIX}-002 MUST NOT {behaviour}. Use {alternative} instead.

Why: {one line}
Check: {how it is verified}

### {PREFIX}-003 SHOULD {behaviour}

Why: {one line}
Exception: {when deviation is allowed}

## Exceptions

{Optional. Who approves a deviation and how to mark it in code, e.g. `// standard-exception: {PREFIX}-00N {reason}`.}

## References

{Optional.}
- {upstream guide}
- Related: {OTHER-ID}

## Deprecated rules

{Optional.}
- {PREFIX}-0NN: removed {YYYY-MM-DD}, replaced by {PREFIX}-0MM.
