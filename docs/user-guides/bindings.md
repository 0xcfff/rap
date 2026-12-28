# Bindings and resolvers

How to connect a policy to its inputs and say where the secrets are. A binding holds pointers to secrets, not the secrets, so it can be committed.

## A binding

```console
$ cat database.yaml
apiVersion: rap/v1
kind: PolicyBinding
id: crm-database
policy: ./policies/crm-database.yaml
parameters:
  username: crm-agent
  password: env://CRM_DATABASE_PASSWORD
metadata:
  envName: DATABASE_URL
```

| Field | Meaning |
| --- | --- |
| `id` | Required. Lowercase letters, digits and hyphens, starting with a letter. Unique in one run. |
| `policy` | Required. A [reference](references.md) to a policy. |
| `parameters` | Values for the open variables of the policy. |
| `resolve` | `full` (default): a missing value is an error. `partial`: values may be missing; only for [sealing a profile](profiles.md#three-parties). |
| `metadata` | Any map. Templates can read it; it has no effect on access. It is not secret. |

`rap show POLICY` lists the variables to fill. `rap show --bindings PATH` shows the result for each binding:

```console
$ rap show --bindings database.yaml
crm-database: CRM database  [crm.database]
  1. postgres://crm-agent:<password>@db.example.com:5432/crm
       sslmode: verify-full
```

For a binding with `resolve: partial`, "Inputs" above the rules lists every variable that is still open, also one that has a default.

## Several bindings

Use the kind `PolicyBindings` for a list in one file, as [bindings.yaml](../../examples/bindings.yaml) does, or several YAML documents in one file, or several files. `--bindings` takes a file or a folder and can be repeated.

In a folder all `*.yaml` and `*.yml` files are read, but not the folders in it. Policies, settings and profiles there are allowed and are not used as bindings. Other YAML files are errors.

A folder without bindings and an empty list, `bindings: []`, give a warning, and the run goes on with what there is. Only `seal` fails if there is no binding at all. A path that does not exist is an error, and so is a file given by itself that is not for bindings, such as a policy.

## Two bindings for one request

If two bindings match the same host, method and path, a proxy cannot tell which secret belongs into a request. `validate` and `seal` warn of that:

```yaml
# reports.yaml
apiVersion: rap/v1
kind: PolicyBindings
bindings:
  - id: reader
    policy: core.http.bearer
    parameters: { token: env://READER, hosts: [reports.example.com], methods: [GET] }
  - id: admin
    policy: core.http.bearer
    parameters: { token: env://ADMIN, hosts: [reports.example.com], paths: [/v1/*] }
```

```console
$ rap validate --bindings reports.yaml
rap validate: warning: reports.yaml:8: bindings[1]: binding "admin" and binding "reader" at reports.yaml:5 can match the same request: reports.example.com, method GET, path /v1/*
valid: 2 bindings
```

The same host with other methods or paths is fine. For a token with an [exact place in the path](policy-reference.md#the-exact-place-in-the-path) only the paths with the token count. Hosts are compared without upper case, and without a port they have port 443. In paths, `%61` is the same as `a`. A value that only a pointer tells, a secret, and a variable that is still open are not compared.

## Pointers and plain values

A value that starts with the scheme of a known resolver, such as `env://`, is a pointer. Every other string is a plain value, `https://...` included.

- A secret variable takes only a pointer. A plain value is an error. The exception is [`core.render.secrets`](policy-reference.md#corerendersecrets).
- A pointer is the whole value. It cannot be a part of a text, list or object, and it cannot fill a list or object variable.
- For a number or boolean variable the text behind the pointer is converted. A number that would change by that is an error: an integer of more than 64 bits, or a decimal of more than about 16 digits. The same goes for numbers in YAML files; put them in quotes for a `string` variable.
- A number is decimal, such as `5432`, `-1.5` or `1e3`. Others are errors, everywhere: `0755` and `08`, `0x1F`, `0o17`, `0b11`, `1_000`, `.inf` and `.nan`. YAML would change them without a word, `0755` to 493. In quotes they are text. In `metadata`, `0x1F`, `.inf` and `.nan` are still read as numbers.
- Each pointer is read once in a run, even if several bindings use it.

In `core.render.secrets` a mistyped scheme makes a plain value of a pointer, and that value becomes the secret. `rap` warns if the scheme has no resolver, also for `ENV://`, as schemes are in lower case:

```yaml
# signing.yaml
apiVersion: rap/v1
kind: PolicyBinding
id: signing
policy: core.render.secrets
parameters:
  signingKey: evn://SIGNING_KEY
```

```console
$ rap validate --bindings signing.yaml
rap validate: warning: signing.yaml:7: parameters.signingKey: looks like a pointer, but no resolver for evn:// is in the settings, looked for in ...; the text itself is used as the secret
valid: 1 binding
```

There is no warning for well-known schemes of URLs and connection strings, such as `https://` and `postgres://`: those can be the secret itself.

`validate`, `show`, `fetch` and `--fake-secrets` read no pointer. Only `render` and `seal` find out that a variable is not set or that its value does not fit.

## Built-in resolvers

| Pointer | Reads |
| --- | --- |
| `env://NAME` | An environment variable. It must be set, but can be empty. |
| `file://path` | A file, without one final line break. A relative path starts at the folder of the binding's file; an absolute one looks like `file:///run/secrets/token`. |

An empty value is valid. Only a failure to read is an error:

```console
$ rap render --bindings database.yaml --template database.env.tmpl --output database.env
rap render: database.yaml:7: parameters.password: env://CRM_DATABASE_PASSWORD: the environment variable is not set
```

## External resolvers

For everything else, name a command in the [settings](references.md#settings). The examples have one:

```console
$ cat .rap/config.yaml
apiVersion: rap/v1
kind: Config
resolvers:
  example:
    command: ./resolve-example.sh
    timeout: 5s
$ cat .rap/resolve-example.sh
#!/bin/sh
# An external resolver: gets the pointer as its only argument and prints the
# value. A real one would ask a secret store.
case $1 in
  "example://github/personal access token") echo "made-up-github-token" ;;
  *)
    echo "no such entry" >&2
    exit 1
    ;;
esac
```

| Field | Meaning |
| --- | --- |
| name under `resolvers` | The scheme, without `://`. `env` and `file` are taken. |
| `command` | The program. A relative path with a slash starts at the folder of the settings file, here `.rap/`; a bare name is looked up in `PATH`. Arguments are not possible: write a script. |
| `timeout` | With a unit, such as `15s`. Default 30 seconds. |

How the command runs:

- It gets the whole pointer as its only argument, `example://github/personal access token` here. There is no shell, so spaces, `&` and `;` need no care.
- Its standard output, without one final line break, is the value.
- It gets no input and cannot ask for a password. Unlock your secret store before.
- A non-zero exit code or the timeout stops `rap`. The error output of the command is shown then, so do not write secrets to it.

```yaml
# extra.yaml
apiVersion: rap/v1
kind: PolicyBinding
id: extra
policy: core.render.secrets
parameters:
  webhookKey: example://webhook
```

```console
$ echo '{{ .values.webhookKey }}' > extra.tmpl
$ rap render --bindings extra.yaml --template extra.tmpl --output extra.txt
rap render: extra.yaml:7: parameters.webhookKey: example://webhook: command /.../resolve-example.sh: exit status 1; its error output:
no such entry
$ echo $?
1
```

Commands come only from the settings. Policies, bindings and profiles from others can use a scheme that is defined there, but cannot define one.

- The settings of a repository count as soon as you run `rap` in it, also in a clone of somebody else's, and they win over your own. Read `.rap/` before you render or seal there, or name your own file with `--config`.
- A binding can name any pointer, so read bindings from others too.
