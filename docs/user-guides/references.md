# References, settings and the cache

How policies and templates are named, where they are downloaded from, and how to work offline.

## Forms

| Form | Example | Recognized by |
| --- | --- | --- |
| Local file | `./policies/crm.yaml` | starts with `./` or `../`; has no version |
| Full address | `github.com/acme/infra//access/policies/crm.yaml@v1.2.0` | contains `//` |
| Short name | `acme.crm@v1.2.0` | everything else |
| Built in | `core.http.bearer` | starts with `core.`; has no version |

They work in `policy` of a binding, in `extends` of a policy, and as arguments of `show`, `validate` and `fetch`. `--template` takes a full address or any local path.

- A local path starts at the folder of the file that contains it; on the command line, at the current folder.
- A full address is a repository, `//`, the path in it, `@` and a version. Leave out `https://`. User names and passwords are refused.
- An argument that has none of these forms can be a secret in the wrong place. Errors show it as `<reference>` or `<address>`.

## Versions

A version is a tag or a full commit ID. A branch or a short commit ID is an error. The owner of a repository can move a tag; a commit never changes. Use a commit if you do not trust the owner to leave the tags alone.

`rap` has no lock file.

## Settings

Two files, both optional:

| Settings | File |
| --- | --- |
| Of a repository | `.rap/config.yaml` in the root of the Git repository that holds the current folder. If a folder further down has a `.rap/` too, the nearest one counts, going up from the current folder. Outside a repository `rap` looks only in the current folder. |
| Your own | `rap/config.yaml` in `$XDG_CONFIG_HOME`, or in `~/.config` without that variable, also on macOS. On Windows in `%AppData%`. |

If both define the same name, that of the repository counts, as a whole. `--config FILE` replaces both.

A settings file has two optional fields: `sources` for short names, and `resolvers` for [external resolvers](bindings.md#external-resolvers).

```yaml
# sources.yaml
apiVersion: rap/v1
kind: Config
sources:
  acme: github.com/acme/infra//access/policies
```

A source is a prefix for one folder of a repository, without a version. Write `//.` for the top folder. In a short name, the part before the first dot is the prefix. In the rest dots become hyphens: `acme.crm.database` is `crm-database.yaml`.

`github.com/acme/infra` is made up; use your own repository. Here it holds the example policies and has the tag `v1.2.0`:

```console
$ rap show acme.crm.database@v1.2.0 --config sources.yaml
CRM database  [crm.database]
acme.crm.database@v1.2.0 -> core.db.postgres

Inputs                          r = required, s = secret
  password  [rs]  string
  username  [r-]  string

Rules
  1. postgres://<username>:<password>@db.example.com:5432/crm
       sslmode: verify-full
```

An unknown prefix is an error that names the files in which `rap` has looked:

```console
$ rap show other.crm@v1.0.0
rap show: other.crm@v1.0.0: unknown prefix other: it is not in sources of the settings, looked for in .rap/config.yaml and /.../rap/config.yaml; a local file starts with ./ or ../
```

`core` and `std` cannot be redefined. `std` stands for the [standard policies](policy-reference.md#standard-policies) of `rap`. Their tags are named `policies/vX.Y.Z`, but a reference has only `vX.Y.Z`. No such tag exists yet.

## Policies in repositories

A policy in a repository can extend others:

- `./` and `../` mean the same repository and commit. They cannot leave the repository.
- Full addresses, `core` and `std` work as everywhere.
- Prefixes from the settings do not work: they are yours, and the policy must mean the same for everybody.

Symbolic links in the repository are not followed, and Git LFS is not supported.

## Downloads and the cache

`rap` downloads with the installed `git` over `https://`, when it needs a version that is not in the cache. `git` cannot ask for a password while `rap` runs. For a private repository use a credential helper, or let `git` rewrite the address to SSH:

```sh
git config --global url.ssh://git@github.com/.insteadOf https://github.com/
```

A download that takes longer than 5 minutes is stopped with an error, and nothing of it stays in the cache. The [library](library.md) can set another limit.

Only the transports `https` and `ssh` are allowed, unless you set `GIT_ALLOW_PROTOCOL`.

The cache is the folder `rap` in your user cache folder, on Linux `$XDG_CACHE_HOME/rap` or `~/.cache/rap`. You can delete it at any time.

A tag in the cache is not checked again: later runs use the commit found first. Only `rap fetch` looks again, and warns if a tag has moved:

```console
$ rap fetch --config sources.yaml acme.crm.database@v1.2.0 \
    --template github.com/acme/infra//access/proxy.yaml.tmpl@v1.2.0
github.com/acme/infra@v1.2.0  ...
```

It prints each version with its commit, shortened to `...` here. `rap fetch --bindings PATH` downloads what bindings need, with everything their policies extend.

## Offline

`--offline` forbids downloads. Run `rap fetch` before, then everything works from the cache. `rap validate --offline` with the same policies and bindings checks that the cache is complete and names every version that is missing:

```console
$ rap validate --offline github.com/acme/infra//access/policies/crm-database.yaml@v1.3.0
rap validate: github.com/acme/infra//access/policies/crm-database.yaml@v1.3.0: github.com/acme/infra@v1.3.0 is not in the cache, and nothing is downloaded with --offline; rap fetch downloads it
```

If a policy is missing, so may be those that it extends, which nobody can name then. `validate` does not check templates: try them with `rap render --offline --fake-secrets`.
