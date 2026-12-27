# Examples

Three policies on top of the core policies, bindings that connect them to their tokens, and a template. Everything works offline, and all tokens are made up. These are not the `std` policies.

| File | Holds |
| --- | --- |
| `policies/telegram.yaml` | Token in the URL path |
| `policies/openrouter.yaml` | Bearer token for one host and path |
| `policies/github-pat.yaml` | One token for two hosts: bearer for the API, basic authentication for Git |
| `bindings.yaml` | Where each token is |
| `rap.yaml`, `resolve-example.sh` | An external resolver for pointers that start with `example://` |
| `proxy.yaml.tmpl` | The template |

Run the commands in this folder.

What does a policy need, and what does it fix?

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
