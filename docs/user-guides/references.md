# References, settings and the cache

How policies and templates are named, where they are downloaded from, how to find one by its ID, and how to work offline.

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

A version is a tag or a full commit ID. A branch or a short commit ID is an error. The owner of a repository can move a tag; a commit never changes. Use a commit if you do not trust the owner to leave the tags alone. But check where a commit ID that somebody gives you comes from: GitHub serves the commits of every fork under the address of the original repository too.

`rap` has no lock file.

## Settings

Two files, both optional:

| Settings | File |
| --- | --- |
| Of a repository | `.rap/config.yaml` in the root of the Git repository that holds the current folder. If a folder further down has a `.rap/` too, the nearest one counts, going up from the current folder. Outside a repository `rap` looks only in the current folder. |
| Your own | `rap/config.yaml` in `$XDG_CONFIG_HOME`, or in `~/.config` without that variable, also on macOS. On Windows in `%AppData%`. |

If both define the same name, that of the repository counts, as a whole. `--config FILE` replaces both.

All fields of a settings file are optional:

| Field | Meaning |
| --- | --- |
| `sources` | Prefixes for short names |
| `resolvers` | [External resolvers](bindings.md#external-resolvers) |
| `lookupPaths` | Folders with policies, only for the [search by ID](#search-by-id). A relative path starts at the folder of the settings file, as a `command` does. Those of both files count. |
| `cacheDir` | The [cache folder](#downloads-and-the-cache), an absolute path. Only in your own settings. |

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

The long form of a source adds a default version, and is otherwise the same. The version is a tag or a full commit ID and counts only for the search by ID; a reference always needs its own:

```yaml
# search.yaml
apiVersion: rap/v1
kind: Config
sources:
  acme:
    address: github.com/acme/infra//access/policies
    version: v1.2.0
```

```console
$ rap show --id crm.database --config search.yaml
CRM database  [crm.database]
github.com/acme/infra//access/policies/crm-database.yaml@v1.2.0 -> core.db.postgres
...
```

`core` cannot be redefined. `std` stands for the [standard policies](policy-reference.md#standard-policies) of `rap`. Their tags are named `policies/vX.Y.Z`, but a reference has only `vX.Y.Z`. No such tag exists yet.

The address of `std` cannot be changed, but it can get a default version, `vX.Y.Z`. A commit ID is an error here: it could be from a fork, and the settings of a repository could pass off any policy as one of `std`. `rap` brings no version of its own:

```yaml
sources:
  std: { version: v0.0.1 }
```

The settings of a repository win here too, so they can choose another version of `std` than your own, also an older one. A warning then names both versions and both files.

## Search by ID

`rap show --id ID` finds a policy by its `id`, and so do programs with `Engine.FindPolicy` of the [library](library.md#find-a-policy-by-its-id). The line with the chain shows the reference that was found, for use in a binding. There a local path starts at the folder of its file, here at the current folder. The other commands, `policy` of a binding and `extends` take only references.

| ID | Searched |
| --- | --- |
| `crm.database` | The core policies, the lookup paths, and each source at its default version. A source without one is left out, also `std`. |
| `crm.database@v1.2.0` | Only the sources, `std` included, at this version. A source that has no such tag or commit is left out. |

- Only the folder itself is searched, not those in it. No version is guessed, and a branch is an error.
- What is missing in the cache is downloaded. If a lookup path has the ID, only what is in the cache already is searched too.
- An ID in several places is an error that names them all: otherwise a repository could replace a policy by using its ID. The same file, or the same path in the same commit, is one place.
- If the settings of a repository define a source that your own have too, both are searched. If they only name another tag of the same folder and the ID is there, that one counts, and a warning names both versions and both files. With a commit ID in place of the tag, both count.
- If the ID is found, one warning names all sources that were not searched: those without a default version, and those that cannot be reached or are not in the cache. Another one names each file whose ID cannot be read. If the ID is not found, the error names them.
- The IDs of all `std` policies start with `std.`, so for another ID there is no warning about `std`.
- A broken policy in a lookup path is an error, and so is a file that is not valid YAML. Bindings and other files there are not checked. In a source a broken file is an error only if it has the ID.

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

The cache is the folder `rap` in your user cache folder, on Linux `$XDG_CACHE_HOME/rap` or `~/.cache/rap`. You can delete it at any time. To use another folder, there are, in this order:

1. the flag `--cache-dir`
2. the environment variable `RAP_CACHE_DIR`, an absolute path
3. `cacheDir` in your own settings file

What is in the cache is not checked again, so use a folder that only you can write to. For the same reason `cacheDir` is an error in the settings of a repository and in a file given with `--config`: a repository could bring a prepared cache with false policies.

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
rap validate: github.com/acme/infra//access/policies/crm-database.yaml@v1.3.0: github.com/acme/infra@v1.3.0 is not in the cache, and nothing is downloaded offline; fetch it first
```

If a policy is missing, so may be those that it extends, which nobody can name then. `validate` does not check templates: try them with `rap render --offline --fake-secrets`.
