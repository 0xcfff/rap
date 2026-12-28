# Standard policies

The `std` policies, one file each. They are released with tags `policies/vX.Y.Z`, separate from the tool; a reference has only `vX.Y.Z`: `std.telegram.bot@v1.0.0`. No version has been published yet. Parameters: [policy-reference.md](../docs/user-guides/policy-reference.md#standard-policies).

| Policy | File | Gives access to |
| --- | --- | --- |
| `std.telegram.bot` | `telegram-bot.yaml` | The Telegram bot API, with a bot token |
| `std.openrouter` | `openrouter.yaml` | The OpenRouter API, with an API key |
| `std.github.pat` | `github-pat.yaml` | The GitHub API and Git over HTTPS, with a personal access token |

- The file name is the short name without `std.`, with hyphens for dots. A system with several kinds of credentials has one policy for each, with the kind in its name.
- The `id` is the short name, such as `std.telegram.bot`. Every policy has a `title`.
- `go test ./policies` checks every file here, also its ID. It needs `git`, but no network.
