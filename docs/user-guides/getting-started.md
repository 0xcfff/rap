# Getting started

A first example, from a policy to a rendered file. Build the command first, as the [README](../../README.md#install) says. The commands on this page run in the folder [examples/](../../examples/) of the repository. All secrets in it are made up.

## 1. Look at a policy

A policy says how a system is accessed. The Telegram bot API expects its token in the URL path:

```console
$ cat policies/telegram.yaml
# The Telegram bot API has the token in the URL path: /bot<token>/sendMessage.
# Files that a bot receives are below /file/bot<token>/.
apiVersion: rap/v1
kind: ResourceAccessPolicy
id: telegram.bot
title: Telegram bot
extends: core.http.token
parameters:
  token: '{{ var "token" }}'
  rules:
    - host: api.telegram.org
      in: [{ path: "/bot<token>/*" }, { path: "/file/bot<token>/*" }]
```

`id` and `title` say which policy this is, for programs and for people. `extends` names the parent. `core.http.token` is built in and covers requests with one secret. This policy fixes the rules and leaves the token open. `rap show` says the same:

```console
$ rap show ./policies/telegram.yaml
Telegram bot  [telegram.bot]
./policies/telegram.yaml -> core.http.token

Inputs                          r = required, s = secret
  token  [rs]  string

Rules
  1. ANY https://api.telegram.org/bot<token>/*
         https://api.telegram.org/file/bot<token>/*
```

The second line is the chain from the policy to its core policy. "Inputs" lists what a binding can give, "Rules" the requests that the policy allows, with the place of the token. [More about the output](commands.md#show)

## 2. Bind it to a secret

A binding fills the open variables. It holds a pointer to the token, not the token:

```yaml
# telegram.yaml
apiVersion: rap/v1
kind: PolicyBinding
id: telegram
policy: ./policies/telegram.yaml
parameters:
  token: env://TELEGRAM_BOT_TOKEN
```

Save it as `telegram.yaml` in `examples/` and check it. `validate` reads no secret, so the variable does not have to be set:

```console
$ rap validate --bindings telegram.yaml
valid: 1 binding
```

## 3. Write a template

A template decides what the result looks like. This one writes a short configuration for an imaginary proxy, which replaces a stand-in with the real token. The client gets only the stand-in:

```yaml
# telegram.conf.tmpl
credentials:
{{- range .bindings }}
  - name: {{ .id }}
    replace: stand-in-for-{{ .id }}
    with: {{ .secrets.token | quote }}
    rules: {{ .parameters.rules | toRawJson }}
{{- end }}
```

Try it with made-up secrets:

```console
$ rap render --bindings telegram.yaml --template telegram.conf.tmpl --fake-secrets
# telegram.conf.tmpl
credentials:
  - name: telegram
    replace: stand-in-for-telegram
    with: "fake-telegram-token"
    rules: [{"host":"api.telegram.org","in":[{"path":"/bot<token>/*"},{"path":"/file/bot<token>/*"}],"methods":["*"],"paths":["/bot<token>/*","/file/bot<token>/*"],"require":true}]
```

The rules are complete: `rap` has added the defaults for methods and `require`, and the [paths](policy-reference.md#the-exact-place-in-the-path) that follow from the places of the token.

## 4. Render for real

```console
$ export TELEGRAM_BOT_TOKEN=made-up-telegram-token
$ rap render --bindings telegram.yaml --template telegram.conf.tmpl --output telegram.conf
$ grep with: telegram.conf
    with: "made-up-telegram-token"
```

The file has mode `0600`. Without `--output` the result goes to standard output, but `render` refuses to print secrets to a terminal.

The policy, the binding and the template can be committed. The rendered file holds the token and cannot.

## Next

- [Write your own policy](policies.md)
- [Keep secrets elsewhere than in the environment](bindings.md#external-resolvers)
- [Send the bindings to another machine or party](profiles.md)
- [More examples](../../examples/README.md): several bindings in one file, GitHub with two hosts, a PostgreSQL connection string
