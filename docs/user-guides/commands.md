# Commands

Every command with its flags, output, exit codes, files and environment variables. `rap COMMAND -h` prints the flags of a command.

| Command | Does | Reads secrets |
| --- | --- | --- |
| [`validate`](#validate) | Checks policies, bindings and profiles | no |
| [`show`](#show) | Shows what a policy needs or what a binding resolves to | no |
| [`render`](#render) | Writes a file from bindings or a profile through a template | yes, unless `--fake-secrets` |
| [`seal`](#seal) | Writes a profile for a recipient, or completes a partial one | yes |
| [`unseal`](#unseal) | Opens a profile with the recipient's private key | yes |
| [`fetch`](#fetch) | Downloads policies and templates to the cache | no |
| [`version`](#version) | Shows the version of the tool and of the formats | no |

## For all commands

Flags can be written with one or two hyphens, as `--flag value` or `--flag=value`, before or after arguments.

| Exit code | Meaning |
| --- | --- |
| 0 | Success. There can be warnings. |
| 1 | The input is wrong or a step failed. |
| 2 | Wrong usage: an unknown command or flag, a missing or contradicting flag, an output that is also an input, or secrets that would go to a terminal. |

Results go to standard output or `--output`; errors and warnings go to standard error. An error in a file starts with the file, line and field. Errors and warnings contain no secrets, except what an [external resolver](bindings.md#external-resolvers) writes to its error output.

`validate`, `show`, `render`, `seal` and `fetch` share these flags, except that `fetch` refuses `--offline`:

| Flag | Meaning |
| --- | --- |
| `--bindings PATH` | A file or folder with [bindings](bindings.md#several-bindings). Can be repeated. |
| `--config FILE` | The only [settings file](references.md#settings) to use. Default: those of the repository and your own, as far as they exist. |
| `--cache-dir FOLDER` | The folder of the [cache](references.md#downloads-and-the-cache). Default: `RAP_CACHE_DIR`, then `cacheDir` of your own settings, then the usual one, see [below](#files-and-environment). |
| `--offline` | Use only the [cache](references.md#downloads-and-the-cache) and download nothing. |

`--profile -` reads a profile from standard input.

`--output FILE` of `render`, `seal` and `unseal` replaces the file as a whole, with mode `0600`. A failed run leaves an existing file as it is. A pipe or a device such as `/dev/null` is written to. An input file is never replaced: a profile, template, binding, policy, values, settings, recipients or key file, a file that a `file://` pointer names, or a link to one of them. That is an error with exit code 2. The script of an external resolver is not protected.

## validate

`rap validate [POLICY...] [--bindings PATH] [--profile FILE]`

Checks all that is given and reports all problems. At least one of the three is required.

| Flag | Meaning |
| --- | --- |
| `--profile FILE` | A profile, sealed or not. Repeat it for all profiles that belong together. |

```console
$ rap validate ./policies/telegram.yaml ./policies/openrouter.yaml --bindings bindings.yaml
valid: 3 bindings, 2 policies
```

What is valid but likely wrong is a warning; the exit code stays 0:

- a variable that a policy declares and never uses, in every policy that is given or that a binding uses, also through `extends`
- two bindings that can match [the same request](bindings.md#two-bindings-for-one-request)
- two different policies with [the same `id`](policies.md#a-policy-file) that are given or that different bindings use, also through `extends`; two versions of one file in Git are not different
- a binding to `core.render.secrets` without parameters
- a folder or a list [without bindings](bindings.md#several-bindings)
- a secret in `core.render.secrets` that looks like [a pointer without a resolver](bindings.md#pointers-and-plain-values)

`seal` gives the same warnings, with `--profile` for the bindings of both. `render` and `show` give only the last two.

For what it cannot see, read about [pointers](bindings.md#pointers-and-plain-values) and [profiles](profiles.md#check-a-profile).

## show

`rap show (POLICY | --id ID) [--set NAME=VALUE]` or `rap show --bindings PATH`

Shows one policy or all bindings: what is still open, and each rule in the form of a request.

```console
$ rap show ./policies/github-pat.yaml
GitHub with a personal access token  [github.pat]
./policies/github-pat.yaml -> core.http.token

Inputs                          r = required, s = secret
  token  [rs]  string

Rules
  1. ANY https://api.github.com/*
       Authorization: Bearer <token>

  2. ANY https://github.com/*
       Authorization: Basic base64(x-access-token:<token>)
```

- At the top are the title and the `id` of the policy, then the chain from the policy to its core policy.
- `Inputs` are the variables that are still open, the required ones first.
- A rule has the methods, `ANY` for all of them, the address, and the places of the secret below. More addresses of the same rule are aligned below the first.
- `<name>` is the value of an open variable. A secret with a value is never printed: it is `<token>`, `<password>` or the name of the parameter that it is in. Other values behind pointers are `<env://NAME>`.
- The addresses are all that the rule allows. If they are wider than the exact place of a token in the path, that place is on a line below.
- `or` starts another place where the secret may be. `or no token` means that a request without it is allowed too: `require: false`.
- A database is a connection URL. `core.render.secrets` has only names.

| Flag | Meaning |
| --- | --- |
| `--id ID` | The `id` of a policy instead of its reference, such as `crm.api` or `crm.api@v1.2.0`. `rap` [searches it](references.md#search-by-id) in the lookup paths and sources of the settings, and prints the same as for the reference. |
| `--set NAME=VALUE` | Fills a variable for a try. Only for a policy, and only for strings, numbers and booleans. Can be repeated. |

The output is for people. Its form can change; use the [library](library.md) in programs.

## render

`rap render (--bindings PATH | --profile FILE) --template FILE [--values FILE] [--output FILE]`

Fills a [template](templates.md) with bindings or with an unsealed profile, not both.

| Flag | Meaning |
| --- | --- |
| `--template FILE` | Required. A local file or a full address with a version. |
| `--profile FILE` | One complete profile with readable secrets, as `unseal` writes it. |
| `--values FILE` | Values that are not secret. Can be repeated; the later file wins. |
| `--fake-secrets` | Replaces every secret with a made-up value and reads none. |
| `--output FILE` | The result. Default: standard output. |

Refuses to print to a terminal, unless `--fake-secrets` is given.

## seal

`rap seal --bindings PATH (-r KEY | -R FILE) [--meta KEY=VALUE] [--force] [--output FILE]`
or `rap seal --bindings PATH --profile FILE [-r KEY | -R FILE] [--meta KEY=VALUE] [--force] [--output FILE]`

Writes a [profile](profiles.md). With `--profile` it completes a partial one.

| Flag | Meaning |
| --- | --- |
| `-r KEY`, `--recipient KEY` | A public age key. Can be repeated. |
| `-R FILE`, `--recipients-file FILE` | A file with public age keys, one on each line; `#` starts a comment. Can be repeated. |
| `--profile FILE` | The profile to complete, and those that it completes itself. The new profile is sealed for the recipients of the first file. `-r` and `-R` only check them: other recipients are an error. Without `-r` and `-R` a warning names the recipients. Only [what is still open](profiles.md#rules) is read and added. |
| `--meta KEY=VALUE` | An entry for `metadata`, readable by everyone. Can be repeated. |
| `--force` | Writes the profile also if a [secret is in a readable field](profiles.md#what-the-encryption-does-not-protect) or a [host that it goes to is still open or hidden from you](profiles.md#rules), or if the `sslmode` is hidden, with a warning. Changes nothing else. |
| `--output FILE` | The profile. Default: standard output. |

## unseal

`rap unseal --profile FILE [--private-key FILE] [--output FILE]`

Opens a profile. Give all files that belong together, in any order.

| Flag | Meaning |
| --- | --- |
| `--profile FILE` | Required. A sealed profile. Can be repeated. |
| `--private-key FILE` | A file with your private age key. Default: the usual SOPS places, see [below](#files-and-environment). |
| `--output FILE` | The profile with readable secrets. Default: standard output. |
| `--offline` | Has no effect: a profile needs nothing else. |

Refuses to print to a terminal.

## fetch

`rap fetch [POLICY...] [--bindings PATH] [--template ADDRESS]`

Downloads what is named, with everything it extends, and checks whether tags have moved. At least one of the three is required. `--template` can be repeated. A local file must exist, also as a template: an address without `//` looks like one. It refuses `--offline`; `rap validate --offline` checks policies and bindings against the cache. [More](references.md#downloads-and-the-cache)

## version

```console
$ rap version
rap ...
format rap/v1
```

## Files and environment

| Name | Used for |
| --- | --- |
| `.rap/config.yaml` | [Settings](references.md#settings) of the repository |
| `$XDG_CONFIG_HOME/rap/config.yaml`, `~/.config/rap/config.yaml`; on Windows `%AppData%\rap\config.yaml` | Your own settings |
| `RAP_CACHE_DIR` | The cache folder, an absolute path, if `--cache-dir` is not given |
| `$XDG_CACHE_HOME/rap`, `~/.cache/rap` | The usual cache on Linux; other systems use their own user cache folder |
| `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_KEY_CMD`, `~/.config/sops/age/keys.txt` | The private key for `unseal` without `--private-key`; [SOPS](https://getsops.io/docs/usage/identities/age/) describes them |
| `GIT_ALLOW_PROTOCOL` | Transports for downloads. Default: `https:ssh` |
