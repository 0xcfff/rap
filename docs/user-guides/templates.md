# Templates

How to turn bindings into files. Templates use the syntax of Go's [text/template](https://pkg.go.dev/text/template).

`--template` takes a local file or the [full address](references.md#forms) of one in a repository. One run of `rap render` writes one file.

## Data

| Name | Content |
| --- | --- |
| `.bindings` | A list with every binding that gives access |
| `.values` | A map with the secrets of `core.render.secrets` bindings and the content of `--values` files |

A binding has these fields:

| Field | Content |
| --- | --- |
| `.id` | The ID of the binding |
| `.policy` | The core policy, such as `core.http.bearer`, not the one named in the binding |
| `.policyId` | The `id` of the policy that the binding names. For a core policy it is the same as `.policy`. |
| `.policyTitle` | The `title` of that policy. It does not exist if the policy has none: use `{{ .policyTitle \| default .policyId }}`. |
| `.parameters` | All parameters that are not secret, defaults included |
| `.secrets` | The secret parameters |
| `.metadata` | The map from the binding |

Different core policies have different [parameters](policy-reference.md#core-policies), so test `.policy` if a file has several kinds. [proxy.yaml.tmpl](../../examples/proxy.yaml.tmpl) takes the HTTP bindings and [database.env.tmpl](../../examples/database.env.tmpl) the PostgreSQL ones:

```console
$ rap render --bindings bindings.yaml --bindings database.yaml --template database.env.tmpl --fake-secrets
DATABASE_URL=postgres://crm-agent:fake-crm-database-password@db.example.com:5432/crm?sslmode=verify-full
```

## Functions

The functions of [slim-sprig](https://go-task.github.io/slim-sprig/) and two more:

| Function | Does |
| --- | --- |
| `toYaml` | Writes a value as YAML. Combine it with `nindent`. |
| `envName` | Makes a name for an environment variable: `github-token` becomes `GITHUB_TOKEN`. |

`env`, `expandenv` and `getHostByName` are removed. A template sees only the data above, so one from another repository cannot read your environment, files or network. It still decides where your secrets land in the output: read it before you use it.

## Encode what you print

A template writes text and knows nothing about the format around it. A secret with a quote or line break can break the file or change its meaning.

- YAML or JSON: `{{ .secrets.token | toJson }}` for a string, `toYaml` for lists and maps.
- URLs: `{{ .secrets.password | urlquery | replace "+" "%20" }}`. `urlquery` writes a space as `+`, which is wrong before the `?`.

## PostgreSQL connection strings

[database.env.tmpl](../../examples/database.env.tmpl) writes a URL for `libpq` and the clients that read the same form. One name or IP address stands before the database, as in the output above. A socket folder or a list of hosts goes behind the `?`, each host with its port:

```yaml
# replicas.yaml
apiVersion: rap/v1
kind: PolicyBindings
bindings:
  - id: replicas
    policy: core.db.postgres
    parameters: { host: "db1.example.com,db2.example.com:5433", database: crm, username: app, password: env://CRM_DATABASE_PASSWORD }
  - id: socket
    policy: core.db.postgres
    parameters: { host: /var/run/postgresql, database: crm, username: app, password: env://CRM_DATABASE_PASSWORD }
```

```console
$ rap render --bindings replicas.yaml --template database.env.tmpl --fake-secrets
REPLICAS=postgres://app:fake-replicas-password@/crm?host=db1.example.com%2Cdb2.example.com&port=5432%2C5433&sslmode=verify-full
SOCKET=postgres://app:fake-socket-password@/crm?host=%2Fvar%2Frun%2Fpostgresql&port=5432&sslmode=verify-full
```

- Such a URL contains `&`. A shell that reads the file needs quotes around it; `docker --env-file` must not have them.
- Clients do not use TLS on a socket, whatever `sslmode` says.
- A client that does not know this form needs a template of its own.

## Values that are not secret

Put them into a YAML file and name it with `--values`. It is a plain map without `apiVersion`. Pointers in it are not read.

```yaml
# signing.yaml
apiVersion: rap/v1
kind: PolicyBinding
id: signing
policy: core.render.secrets
parameters:
  signingKey: env://SIGNING_KEY
```

```yaml
# values.yaml
logLevel: info
```

```yaml
{{- /* agent.yaml.tmpl */ -}}
logLevel: {{ .values.logLevel }}
signingKey: {{ .values.signingKey | toJson }}
```

```console
$ rap render --bindings signing.yaml --values values.yaml --template agent.yaml.tmpl --fake-secrets
logLevel: info
signingKey: "fake-signing-signingKey"
```

`--values` can be repeated; for the same name the later file wins, and it replaces the whole value. A name that is in a values file and in a binding, or in two bindings, is an error.

## Missing values

Printing a value that does not exist is an error, not `<no value>`:

```console
$ echo '{{ range .bindings }}{{ .metadata.owner }}{{ end }}' > owner.tmpl
$ rap render --bindings database.yaml --template owner.tmpl --fake-secrets
rap render: owner.tmpl:1: .metadata.owner has no value
```

Use `default` for a value that can be missing, as in `{{ .metadata.envName | default (envName .id) }}`, or test it with `if`.

## Made-up secrets

`--fake-secrets` replaces every secret, and every value behind a pointer, with a made-up one such as `fake-telegram-token`. No resolver runs, and the result can go to a terminal. Values that are not read are not checked.

## Errors

Errors name the template and the line. The message of a failed function is hidden if it could contain a secret. The message of `fail "..."` is shown if it is written in the template as it is.
