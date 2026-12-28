# rap

Resource Access Policy CLI — decouples how systems are accessed from the credentials used and the proxies or runtimes that enforce them.

- A **policy** says how a system is accessed: which hosts and paths, and where in a request the secret goes. It has an ID and a title. It contains no secret.
- A **binding** connects a policy to its inputs and says where each secret is, for example in an environment variable. It contains no secret either.
- A **template** turns the result into a file for a proxy, an agent or another program. That file holds the secrets.
- A **profile** carries bindings with their secrets, encrypted, to another party that renders the files itself.

`rap` writes files. It is not a proxy and enforces nothing: that is up to the program that reads the files.

## Install

There is no release yet, and formats, flags and behaviour can still change. Build the command from source; it needs the Go version in [go.mod](go.mod):

```sh
git clone https://github.com/0xcfff/rap.git
cd rap
go install ./cmd/rap
```

This puts `rap` into the folder that `go env GOBIN` names, or `bin` in the folder of `go env GOPATH`. Policies and templates from Git repositories also need `git`.

## Example

A policy for an API with a bearer token:

```yaml
# crm.yaml
apiVersion: rap/v1
kind: ResourceAccessPolicy
id: crm
title: CRM API
extends: core.http.bearer
parameters:
  token: '{{ var "token" }}'
  hosts: [crm.example.com]
```

A binding that says where the token is:

```yaml
# crm-binding.yaml
apiVersion: rap/v1
kind: PolicyBinding
id: crm
policy: ./crm.yaml
parameters:
  token: env://CRM_TOKEN
```

A template for the file you need:

```
# proxy.conf.tmpl
{{- range .bindings }}
{{ range .parameters.hosts }}{{ . }} {{ end }}{{ .parameters.header }}: {{ .parameters.prefix }}{{ .secrets.token }}
{{- end }}
```

Look at what the policy allows, check the binding, then render the file. Only you can read it:

```console
$ rap show ./crm.yaml
CRM API  [crm]
./crm.yaml -> core.http.bearer

Inputs                          r = required, s = secret
  token  [rs]  string

Rules
  1. ANY https://crm.example.com/*
       Authorization: Bearer <token>
$ rap validate --bindings crm-binding.yaml
valid: 1 binding
$ export CRM_TOKEN=made-up-token
$ rap render --bindings crm-binding.yaml --template proxy.conf.tmpl --output proxy.conf
$ cat proxy.conf
# proxy.conf.tmpl
crm.example.com Authorization: Bearer made-up-token
```

## Documentation

- [Getting started](docs/user-guides/getting-started.md): from a policy to a rendered file, step by step
- [All guides](docs/user-guides/INDEX.md): policies, bindings, references, templates, profiles, commands, the Go library
- [Examples](examples/README.md): files to try
- [Standard policies](policies/README.md)
- To change `rap` itself: [AGENTS.md](AGENTS.md) and [docs/](docs/INDEX.md)

## License

[MIT](LICENSE)
