# Policy reference

The policies that come with `rap`: the `core` policies, which are built in, and the `std` policies, which extend them for single systems. `rap show` prints the same for the version you have.

## Core policies

Every chain ends at one of these. They have no version.

| Policy | For |
| --- | --- |
| [`core.http.bearer`](#corehttpbearer) | A token in a header |
| [`core.http.basic`](#corehttpbasic) | Basic authentication |
| [`core.http.token`](#corehttptoken) | One token for several hosts or in unusual places |
| [`core.db.postgres`](#coredbpostgres) | A PostgreSQL database |
| [`core.render.secrets`](#corerendersecrets) | Secrets for templates, without access to a system |

`rap` checks the values and passes them to the template. What a rule means in practice is up to the proxy or program that reads the rendered file.

### core.http.bearer

```console
$ rap show core.http.bearer
core.http.bearer

Fill in:
  hosts    list, required
  token    string, secret, required
  header   string, default Authorization
  methods  list, default [*]
  paths    list, default [/*]
  prefix   string, default "Bearer "
  require  boolean, default true
```

The request has the header `header` with `prefix` and the token. For a plain API key set `header: X-Api-Key` and `prefix: ""`.

### core.http.basic

```console
$ rap show core.http.basic
core.http.basic

Fill in:
  hosts     list, required
  password  string, secret, required
  username  string, required
  methods   list, default [*]
  paths     list, default [/*]
  require   boolean, default true
```

`username` must not contain a colon.

### core.http.token

```console
$ rap show core.http.token
core.http.token

Fill in:
  rules   list, required
  token   string, secret, required
```

`rules` is a list. Each rule has these fields:

| Field | Meaning | Default |
| --- | --- | --- |
| `host` | One host | required |
| `methods`, `paths`, `require` | As [below](#shared-parameters) | as below; for `paths` see [the exact place](#the-exact-place-in-the-path) |
| `in` | A list of places where the secret may be | the header `Authorization` after `Bearer ` |

A place is one of these:

| Place | The secret is |
| --- | --- |
| `{ header: X-Api-Key }` | The value of the header |
| `{ header: Authorization, prefix: "token " }` | The value of the header after a prefix |
| `{ query: key }` | The query parameter `key` |
| `{ path: "/bot<token>/*" }` | The part of the URL path where `<token>` stands: [more](#the-exact-place-in-the-path) |
| `{ path: true }` | Somewhere in the URL path, if the place is not known |
| `{ basic: { username: x-access-token } }` | The password of basic authentication for this user |

A header without `prefix` has no prefix, also if it is `Authorization`. Only a rule without `in` gets `Bearer `.

#### The exact place in the path

The value of `path` starts with `/` and has the text `<token>` exactly once. Everything else follows the rules for `paths`, so `*` can be the last part. `<token>` stands for one or more characters without a slash. [Expressions](policies.md#expressions) work as in `paths`: `/{{ .tenant }}/<token>/*`. Their values cannot bring in a second `<token>`.

How it works together with the `paths` of the rule:

- Without `paths`, and with an exact path for every place in `in`, the rule allows only these paths.
- Without `paths`, and with another place in `in` too, such as a header or `path: true`, the rule allows every path, as usual.
- `paths` limits which requests are allowed. `in` still says where the token is. In such a rule `<token>` in `paths` means the token too: `/bot<token>/sendMessage`.
- `paths` must be able to match every exact path. It is an error if none of them can, as `/v1/*` for `/bot<token>/*`.

Templates see both as they are, with the text `<token>`: `in: [{ path: "/bot<token>/*" }]` and `paths: ["/bot<token>/*"]`. `toJson` writes `<` as `\u003c`, which means the same in JSON; `toRawJson` does not.

### Shared parameters

| Parameter | Rules |
| --- | --- |
| `hosts`, `host` | A name or an IP address, optionally with a port: `api.example.com`, `api.example.com:8443`. No scheme, path or wildcard. |
| `methods` | A list, `[*]` for all. `*` cannot be mixed with others. |
| `paths` | A list. Each starts with `/`. `/x/*` is `/x` and everything below, but not `/xy`; `/*` is everything. `*` can only be the last part. Parts such as `..`, `//`, `?` and encoded slashes are errors, because servers read them in different ways. |
| `require` | `true`: a request in which the client does not send its stand-in for the secret must be refused. |

A stand-in is what a client holds instead of the secret, for a proxy to replace. Policies do not define it. Your template makes it up, by the rules of the proxy.

### core.db.postgres

```console
$ rap show core.db.postgres
core.db.postgres

Fill in:
  database  string, required
  host      string, required
  password  string, secret, required
  username  string, required
  port      number, default 5432
  sslmode   string, default verify-full
```

- `host` is whatever PostgreSQL supports: a name, an IP address, the folder of a socket such as `/var/run/postgresql`, or a list such as `db1,db2`. `rap` does not check it.
- `port` is one number for all hosts. To give a host its own, write it in `host`: `db1:5433,db2` or `[2001:db8::1]:5433`.
- `sslmode` is one of `disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full`. Only the last checks both the certificate and the host name.
- The program that connects gets the password itself. [database.env.tmpl](../../examples/database.env.tmpl) renders a [connection string](templates.md#postgresql-connection-strings) for every kind of host.

### core.render.secrets

Takes any names; all values are secret. Use it for secrets that a template needs but that give access to nothing a policy describes, such as a signing key. A binding uses it directly; no policy can extend it. The values are in [`.values`](templates.md#data), not in `.bindings`.

Unlike elsewhere, a value written in the binding is allowed here and treated as a secret. It is in the file in plain text, so prefer a pointer.

## Standard policies

The `std` policies are in the folder [policies/](../../policies/README.md) of the `rap` repository. The short name is also the `id`.

| Policy | Extends | Fill in | Fixed |
| --- | --- | --- | --- |
| `std.telegram.bot` | `core.http.token` | `token` | `api.telegram.org`, token in the URL path: `/bot<token>/*` and, for files, `/file/bot<token>/*` |
| `std.openrouter` | `core.http.bearer` | `token` | `openrouter.ai`, paths `/api/v1/*` |
| `std.github.pat` | `core.http.token` | `token` | `api.github.com` with a bearer header; `github.com` with basic authentication for the user `x-access-token` |

No version has been published yet, so a reference such as `std.telegram.bot@v1.0.0` does not work today. Until then use the files in a clone of the repository, or copy them. From `examples/`:

```console
$ rap show ../policies/github-pat.yaml
../policies/github-pat.yaml  ->  core.http.token

Fill in:
  token   string, secret, required

Fixed:
  rules   api.github.com, any method, any path, secret in the header Authorization after "Bearer "
          github.com, any method, any path, secret in the password of basic authentication for user x-access-token
```
