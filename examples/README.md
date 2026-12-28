# Examples

Policies on top of the core policies, bindings that connect them to their secrets, and templates. Everything works offline, and all secrets are made up. These are not the `std` policies. The [guides](../docs/user-guides/INDEX.md) explain them.

| File | Holds |
| --- | --- |
| `policies/telegram.yaml` | Token at an exact place in the URL path, for the API and for files |
| `policies/openrouter.yaml` | Bearer token for one host and path |
| `policies/github-pat.yaml` | One token for two hosts: bearer for the API, basic authentication for Git |
| `bindings.yaml` | Where each token is |
| `.rap/` | Settings: an external resolver for pointers that start with `example://`, and its script |
| `proxy.yaml.tmpl` | The template for a proxy. It also makes up the stand-in that a client sends in place of each secret |
| `policies/crm-database.yaml`, `database.yaml` | A PostgreSQL database and its binding |
| `database.env.tmpl` | The template for connection strings |

Run the commands in this folder.

What does a policy need, and which requests does it allow?

```sh
rap show ./policies/telegram.yaml
rap show ./policies/openrouter.yaml
rap show ./policies/github-pat.yaml
rap show ./policies/openrouter.yaml --set token=test
```

Check the policies and bindings, and show what the bindings resolve to. Neither reads a token:

```sh
rap validate ./policies/telegram.yaml ./policies/openrouter.yaml ./policies/github-pat.yaml
rap validate --bindings bindings.yaml
rap show --bindings bindings.yaml
```

Render with made-up secrets, which also reads no token:

```sh
rap render --bindings bindings.yaml --template proxy.yaml.tmpl --fake-secrets
```

Render for real. Two tokens come from the environment, the third from the script. Only you can read the result:

```sh
export TELEGRAM_BOT_TOKEN=made-up-telegram-token
export OPENROUTER_API_KEY=made-up-openrouter-key
rap render --bindings bindings.yaml --template proxy.yaml.tmpl --output proxy.yaml
```

No proxy replaces the password of a PostgreSQL binding: the program gets the connection string itself. The template encodes special characters in it:

```sh
export CRM_DATABASE_PASSWORD='made-up+100%/p@ss:word?#&'
rap show ./policies/crm-database.yaml
rap render --bindings database.yaml --template database.env.tmpl --output database.env
```

Both kinds of bindings can be used together. Each template takes those it is made for:

```sh
rap render --bindings bindings.yaml --bindings database.yaml --template proxy.yaml.tmpl --fake-secrets
rap render --bindings bindings.yaml --bindings database.yaml --template database.env.tmpl --fake-secrets
```
