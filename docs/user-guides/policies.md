# Writing policies

How to describe access to a system in a policy. For what the built-in policies accept, see [policy-reference.md](policy-reference.md).

## A policy file

```yaml
# orders.yaml
# The orders API: a key in its own header, one region, reading only by default.
apiVersion: rap/v1
kind: ResourceAccessPolicy
id: orders
title: Orders API
extends: core.http.bearer
vars:
  region: { default: eu }
  methods: { default: [GET] }
parameters:
  token: '{{ .account }}.{{ .key }}'
  hosts: ['{{ .region }}.orders.example.com']
  header: X-Api-Key
  prefix: ""
  methods: '{{ .methods }}'
  paths: '{{ var "paths" }}'
```

| Field | Meaning |
| --- | --- |
| `id` | Required. A technical name: parts joined by dots, each of lowercase letters, digits and hyphens, starting with a letter. `core.` at the start is reserved. |
| `title` | A name for people, such as `Internal GitLab`: one line, at most 100 characters, no expressions. |
| `extends` | Required. The parent: a [core policy](policy-reference.md#core-policies) or another policy, by [reference](references.md). |
| `parameters` | Values for the variables that the parent leaves open. |
| `vars` | New variables of this policy: `type`, `default` and `secret`, all optional. |

- A file holds exactly one policy. Unknown fields are errors, as in all files of `rap`.
- Bindings and policies find a policy by its [address, file or short name](references.md), never by its ID. The ID does not have to match the file name.
- Two policies of one chain cannot have the same ID. If different bindings use two different policies with the same ID, `validate` and `seal` warn. `validate` also compares the policies that are given to it.
- Templates get [both](templates.md#data). They are readable for everyone in a [profile](profiles.md).
- Put expressions in quotes. YAML reads `{{` without them as the start of a map.

## Fix, seal or pass on

A chain starts at a policy and ends at a core policy. Each policy sees only the variables that its parent leaves open. For each of them it does one of three things:

| In `parameters` | Effect |
| --- | --- |
| A value: `header: X-Api-Key` | **Fixed.** Nobody further down can change it. |
| Nothing | **Sealed.** The variable gets its default, and nobody further down can change it. Without a default this is an error. |
| Itself: `paths: '{{ var "paths" }}'` | **Passed on.** It stays open with the same name, type, default and secrecy. |

So a binding can change only what every policy in the chain has left open. Sealing is the default on purpose: a policy that does not mention `methods` or `require` does not leave them open by accident.

`show` tells what is left:

```console
$ rap show ./orders.yaml
Orders API  [orders]
./orders.yaml -> core.http.bearer

Inputs                          r = required, s = secret
  account  [rs]  string
  key      [rs]  string
  methods  [--]  list    (default=GET)
  paths    [--]  list    (default=/*)
  region   [--]  string  (default=eu)

Rules
  1. <methods> https://<region>.orders.example.com<paths>
       X-Api-Key: <account>.<key>
```

`<name>` stands for an open variable. `require` is not mentioned in the file, so it is sealed with its default. `show` prints it only if it is not `true`. [More about the output](commands.md#show)

## New variables

An expression `{{ .name }}` uses a variable of the policy itself. There are two ways to declare one:

- Use it: `account` and `key` above. It is a required string.
- List it under `vars` to give a type, a default, or `secret: true`. Types are `string` (the default), `number`, `boolean`, `list` and `object`. Without `type` a variable has the type of its default.

New variables are open for the next level: another policy or a binding.

To change only the default of a variable of the parent, declare a new one with the same name and use it, as `methods` does above. In a default, `{{ (var "methods").default }}` gives the default of the parent.

## Expressions

| Expression | Gives |
| --- | --- |
| `{{ .name }}` | A variable of this policy |
| `{{ var "name" }}` | A variable of the parent, which is passed on |
| `{{ (var "name").default }}` | The default of a variable of the parent |
| `{{ .id }}` | The ID of the **binding**, not the `id` of this policy |

No expression gives the ID or the title of the policy. Two bindings to one policy have different IDs, so `{{ .id }}` can tell them apart.

There are no functions, conditions, environment variables or resolvers. A policy can come from someone else; it must not be able to read anything.

- An expression that is the whole value keeps its type: `'{{ .methods }}'` is a list.
- Inside other text it becomes text: `'{{ .region }}.orders.example.com'`. A list or object cannot be used there.
- A default can use only `{{ .id }}` and `{{ (var "name").default }}`.

### A value in a part of a host or path

A policy that writes `{{ .region }}.orders.example.com` leaves the region open, not the host. So a value that fills only a part of a host or path must stay inside that part:

| Part of | The value cannot have |
| --- | --- |
| a host, also of a database | anything but letters, digits, `-`, `_` and `.`; no `..`; no dot if the policy writes none after it, as in `db{{ .shard }}` or `10.0.0.{{ .server }}`: it could change the domain |
| a path in `paths` or `in` | `/`, `\`, `*`, `?`, `#`, `<` or `>`, not even encoded, or a character that some servers turn into `.`, `/` or `\`, such as a fullwidth one; it cannot make the parts `.` and `..` |

It cannot be empty either: `/v1/tenants{{ .tenant }}/*` would then allow all tenants. If you mean that, give the variable the default `""` in the same policy. The default counts only as long as nobody gives a value.

This holds for a value from a binding, a default, another policy and a profile. To leave more open, make the variable the whole value: `hosts: ['{{ .host }}']` takes any host, and `paths: '{{ .paths }}'` any list of paths. For two parts of a path use two variables: `/{{ .group }}/{{ .project }}/*`.

## Secrecy

Whatever feeds a secret is secret. `token` is secret in the core policy, so `account` and `key` are secret too, without saying so. A policy cannot take secrecy away.

- A policy cannot contain a secret, not even as a default. `token: abc` is an error.
- A binding must give a [pointer](bindings.md#pointers-and-plain-values) for a secret, not its value.
- A secret used in a parameter that is not secret makes that parameter secret.

`show` prints no value of a secret, only `<token>` or `<password>`. As long as it has no value, `show` prints its expression as the policy has it, such as `<account>.<key>` for `{{ .account }}.{{ .key }}`. This includes the text around it. Do not write a part of a real secret there.

## A chain

A second policy for a team that may only read orders:

```yaml
# team-orders.yaml
apiVersion: rap/v1
kind: ResourceAccessPolicy
id: orders.team
title: Orders API, read only
extends: ./orders.yaml
parameters:
  account: '{{ var "account" }}'
  key: '{{ var "key" }}'
  paths: [/v1/orders/*]
```

It passes on the two parts of the key, fixes the paths, and seals the region and the methods:

```console
$ rap show ./team-orders.yaml
Orders API, read only  [orders.team]
./team-orders.yaml -> ./orders.yaml -> core.http.bearer

Inputs                          r = required, s = secret
  account  [rs]  string
  key      [rs]  string

Rules
  1. GET https://eu.orders.example.com/v1/orders/*
       X-Api-Key: <account>.<key>
```

A binding cannot reopen the region:

```yaml
# team-binding.yaml
apiVersion: rap/v1
kind: PolicyBinding
id: orders
policy: ./team-orders.yaml
parameters:
  account: env://ORDERS_ACCOUNT
  key: env://ORDERS_KEY
  region: us
```

```console
$ rap validate --bindings team-binding.yaml
rap validate: team-binding.yaml:9: parameters.region: is sealed by team-orders.yaml and cannot be changed
$ echo $?
1
```

## Check a policy

- `rap show POLICY` checks it and shows what is open and which requests it allows.
- `rap show POLICY --set name=value` fills a string, number or boolean variable for a try. Secrets are allowed here but land in the history of your shell: use made-up ones.
- `rap validate POLICY...` checks several. It also warns of variables under `vars` that nothing uses, in these policies and in those they extend, and of different policies with the same ID. With `--bindings` it looks at the policies of the bindings too.

```console
$ rap show ./team-orders.yaml --set account=made-up --set key=made-up
Orders API, read only  [orders.team]
./team-orders.yaml -> ./orders.yaml -> core.http.bearer

Rules
  1. GET https://eu.orders.example.com/v1/orders/*
       X-Api-Key: <token>
```

## Problems you may meet

| Message | Cause |
| --- | --- |
| `required by the parent policy: set it or pass it on` | A variable without a default is not mentioned. |
| `is sealed by {file} and cannot be changed`, `is fixed by ...` | An earlier policy has decided. Change that policy, or use another. |
| `unknown variable; the open ones are ...` | A wrong name under `parameters`. |
| `not a valid expression` | Something other than the four expressions above. |
| `{name} fills only a part of this host`, `... of this path`, `{name} is at the end of this host` | The value of the variable is empty, or has a character that would lead [out of its part](#a-value-in-a-part-of-a-host-or-path). |
| `is also the ID of {file}, which this policy extends` | Two policies of the chain have the same `id`, often after copying a file. |
| `cycle: ...` | A policy extends itself through others. |
