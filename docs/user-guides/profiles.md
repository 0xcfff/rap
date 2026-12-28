# Profiles

How to pass bindings with their secrets to another party, encrypted. The recipient needs neither your policies nor your secret store, only its private key.

A profile is a [SOPS](https://getsops.io/) file for [age](https://age-encryption.org/) keys. Only the secrets in it are encrypted. Read [what the encryption does not protect](#what-the-encryption-does-not-protect) before you rely on it.

The commands on this page run in [examples/](../../examples/). The parties share one folder here; in practice each has its own. In the output, `...` stands for text that is left out.

## Two parties

The **recipient** makes a key pair once, with `age-keygen` from age, and gives the public key to the sender. The private key stays where it is:

```console
$ age-keygen -o agent.key
Public key: age1...
$ age-keygen -y agent.key > agent.pub
```

Newer versions of `age-keygen` make keys that start with `age1pq1` and are about 2000 characters long, so a file is easier than an argument. `rap` accepts these and the short ones. SSH keys and age plugins are not supported.

The **sender** seals the bindings. `seal` reads the secrets, as `render` does:

```console
$ export CRM_DATABASE_PASSWORD=made-up-password
$ rap seal --bindings database.yaml -R agent.pub --output database.profile.yaml
$ cat database.profile.yaml
apiVersion: rap/v1
kind: ResourceAccessProfile
bindings:
  - id: crm-database
    resolvedFrom: ./policies/crm-database.yaml
    policy: core.db.postgres
    policyId: crm.database
    policyTitle: CRM database
    metadata:
      envName: DATABASE_URL
    parameters:
      database: crm
      host: db.example.com
      port: 5432
      sslmode: verify-full
      username: crm-agent
    secrets:
      - name: password
        secretValue: ENC[AES256_GCM,data:...,type:str]
sops:
  age:
...
      recipient: age1...
  encrypted_regex: ^secretValue$
...
```

`-r` takes a public key as an argument, `-R` a file with one on each line. Both can be repeated: every recipient can open the whole profile.

The binding is resolved to its core policy, with all defaults. `policyId` and `policyTitle` say which policy it was made from; a core policy has only its name. The template is not in the profile; the recipient has its own.

The **recipient** opens the profile and renders. The pipe keeps the secrets off the disk until the last file:

```console
$ rap unseal --profile database.profile.yaml --private-key agent.key \
    | rap render --profile - --template database.env.tmpl --output database.env
$ cat database.env
DATABASE_URL=postgres://crm-agent:made-up-password@db.example.com:5432/crm?sslmode=verify-full
```

Only `unseal` uses a private key. Without `--private-key` it looks in the [usual SOPS places](commands.md#files-and-environment).

Standard `sops` can decrypt a profile too, but use `sops decrypt --output-type json`. Plain `sops decrypt` writes some secrets wrong, partly without an error: texts with a line break that start with a tab, space or line break. A text that starts with a tab becomes `null`. The profile itself is right, and `rap unseal` and the JSON output give the exact text ([details](../engineering/sops-compatibility.md#known-limits)).

## Three parties

Two parties can each give a part of the values, and neither sees the secrets of the other. The first knows the Telegram token and the user name of the database. It marks the second binding as partial:

```yaml
# first.yaml
apiVersion: rap/v1
kind: PolicyBindings
bindings:
  - id: telegram
    policy: ./policies/telegram.yaml
    parameters:
      token: env://TELEGRAM_BOT_TOKEN
  - id: crm-database
    policy: ./policies/crm-database.yaml
    resolve: partial
    parameters:
      username: crm-agent
```

```console
$ export TELEGRAM_BOT_TOKEN=made-up-telegram-token
$ rap seal --bindings first.yaml -R agent.pub --output first.profile.yaml
```

A partial binding keeps its own policy. The profile carries a copy of that policy and of those it extends, except core policies.

The second party has the password. Its binding has the same `id` and `policy` and gives only what is missing:

```yaml
# second.yaml
apiVersion: rap/v1
kind: PolicyBinding
id: crm-database
policy: ./policies/crm-database.yaml
parameters:
  password: env://CRM_DATABASE_PASSWORD
metadata:
  envName: DATABASE_URL
```

```console
$ rap seal --profile first.profile.yaml --bindings second.yaml -R agent.pub --output second.profile.yaml
$ cat second.profile.yaml
apiVersion: rap/v1
kind: ResourceAccessProfile
completes: sha256:...
bindings:
  - id: crm-database
    resolvedFrom: ./policies/crm-database.yaml
    policy: ./crm-database.yaml
    resolved: false
    metadata:
      envName: DATABASE_URL
    secrets:
      - name: password
        secretValue: ENC[AES256_GCM,data:...,type:str]
sops:
  age:
...
      recipient: age1...
  encrypted_regex: ^secretValue$
...
```

The second file is always sealed for the recipients of the first one. `-R agent.pub` checks here that these are the right ones: other recipients are an error. Without `-r` and `-R`, `seal` takes them over and names them in a warning.

The result is a second file with only the new values. It never holds policies: those of the first file count, and `rap` refuses a second file that brings its own. `completes` is the hash of the first file, which never changes. The second party needs no private key and cannot read the Telegram token.

The recipient needs both files, in any order:

```console
$ rap unseal --profile second.profile.yaml --profile first.profile.yaml --private-key agent.key --output both.yaml
$ rap render --profile both.yaml --template database.env.tmpl --output database.env
$ cat database.env
DATABASE_URL=postgres://crm-agent:made-up-password@db.example.com:5432/crm?sslmode=verify-full
```

One file alone cannot be opened:

```console
$ rap unseal --profile first.profile.yaml --private-key agent.key --output both.yaml
rap unseal: first.profile.yaml:28: bindings[1].parameters.password: required, but has no value
```

### Rules

- A value that was given is final. `seal` leaves out what the bindings give for it again and does not read the pointer. It warns if a plain value differs from the one in the profile, or cannot be compared because that one is a secret. It fails if the secrets would go to other hosts with your value, or if yours is a stricter `sslmode`: the message names both. A pointer is not read and so not compared. `unseal` refuses a file that gives a value twice.
- So several parties can use one folder of bindings, and each adds what is still open. Bindings that are complete in the profile are left out too, with a warning if yours would send the secrets to other hosts, as far as that is known without reading a pointer. Bindings that the profile does not have give a warning. If nothing is left to add, `seal` fails.
- The second party can fill **every** variable that is still open, also one that has a default. Defaults are applied only when everything is unsealed. If the first party cares about such a value, it must give it in its binding or fix it in the policy.
- Whoever adds a secret must know where it goes. `seal` fails if a variable that is a part of a host or port for that secret has no value yet, also if it has a default, because the next party could fill it. Give the value in your binding, or let the party that knows the host go first. `--force` writes the file with a warning; it then also accepts a [secret in a readable field](#what-the-encryption-does-not-protect). An `sslmode` without a value gives only a warning.
- `seal` fails in the same way if an earlier file has such a value, or the `sslmode`, as a secret: you cannot see where your secret would go. The message says so if your own value for it is not used. `--force` accepts this too. You can still hide a host that goes with your own secret, if the policy declares its variable as secret.
- If an earlier file has a part of a path, the name of a query parameter or the `database` as a secret, `seal` only warns and names these fields, such as `rules[0].paths[0]`.
- In a partial binding, a value can be among the `secrets` only if the policy declares its variable as secret. `rap` refuses a file that hides anything else.
- The second party must have the policy that its binding names, with everything that it extends. `seal` [compares it](#two-versions-of-a-policy) with the carried copy.
- With the binding of the second party every variable must have a value or a default, unless it says `resolve: partial` too. A third file then completes the second. Whoever makes it needs all files before it: `--profile first --profile second`.
- Bindings that are complete in the first file cannot be changed, and no new ones can be added. The same goes for entries of `metadata` that are there already.

### Two versions of a policy

The recipient uses the policies that the first file carries, and they decide where every secret goes. So `seal --profile` compares them with those that the second party has. If a policy is missing, `seal` fails, also with `--offline`: run `rap fetch --bindings PATH` before. It never downloads from an address that only the profile names.

A policy with another `id` is another policy, and `seal` fails. If both versions say the same, `seal` says nothing. Comments, formatting and the `title` do not count. If they differ, the hosts decide, with their ports and with all values that both parties give:

| Hosts | `seal` |
| --- | --- |
| The same | Gives a warning and writes the profile. |
| Others | Fails and names the hosts of both. |
| Still open in one version | Fails, unless the other has the same expression and the same default. If you add a secret, an open host is an error in any case, see above. |

It also fails if

- the versions are based on different core policies;
- the copy has a weaker `sslmode` for PostgreSQL;
- your version treats a variable as secret that you give, and the copy does not: everyone could read it;
- the copy treats a variable as secret, your version does not, and you give a plain value for it: use a pointer;
- your value for a host is not used and your version of the policy would send the secrets to another host with it.

Here the second party has a newer version of the policy, with another host:

```console
$ sed -i.bak 's/db.example.com/db.example.net/' policies/crm-database.yaml
$ rap seal --profile first.profile.yaml --bindings second.yaml -R agent.pub --output third.profile.yaml
rap seal: second.yaml:5: policy: the versions of ./policies/crm-database.yaml differ in where the secrets go: to db.example.com:5432 in the copy in first.profile.yaml, to db.example.net:5432 in yours
$ mv policies/crm-database.yaml.bak policies/crm-database.yaml
```

With the same host and another database, it is a warning:

```console
$ sed -i.bak 's/database: crm/database: crm2/' policies/crm-database.yaml
$ rap seal --profile first.profile.yaml --bindings second.yaml -R agent.pub --output third.profile.yaml
rap seal: warning: second.yaml:5: policy: your version of ./policies/crm-database.yaml and the copy in first.profile.yaml differ; both send the secrets to db.example.com:5432, and the recipient uses the copy
$ mv policies/crm-database.yaml.bak policies/crm-database.yaml
```

## Metadata

`seal --meta key=value` adds an entry to `metadata` of the profile, for example a ticket number. Everyone can read it, and it proves nothing. The `metadata` of the bindings is in the profile as well.

## Check a profile

`rap validate --profile FILE` checks the form of a profile, sealed or not, and whether several files fit together. It gives the same [warnings](commands.md#validate) as for bindings. It has no key, so it checks neither the secrets nor the checksum. Only `unseal` finds a change:

```console
$ sed 's/db.example.com/db.example.net/' database.profile.yaml > changed.profile.yaml
$ rap validate --profile changed.profile.yaml
valid: 1 profile
$ rap unseal --profile changed.profile.yaml --private-key agent.key --output changed.yaml
rap unseal: changed.profile.yaml: the file was changed after it was sealed: the SOPS checksum or a secret does not match
```

## What the encryption does not protect

What is protected: nobody but the recipients can read a secret, and `unseal` refuses a file in which somebody without a recipient's key has changed a value or exchanged two secrets.

What is not:

- **Who made the profile.** There are no signatures yet. Anyone who knows a public key can seal a new profile for it, with other hosts and other secrets. Get profiles over a channel you trust, or compare the SHA-256 of the file over a second one.
- **The list of recipients.** The checksum leaves it out, so it can be changed without notice. The second party seals for the recipients that the first file names. Somebody who has put in their own key could then read the secrets of the second party. Give `-r` or `-R` with a key you got from the recipient, as above: `seal` fails if the first file names others. Without them, compare the recipients in the warning yourself.
- **Where your secret goes, if you are the second party.** The comparison above covers the policies, not everything:
  - A host that the policy leaves open is up to whoever gives it. If you add a secret and the first party gave the host, `seal` warns and names it: check that it is the right one. There is no warning if your policy fixes the host or your binding gives the same value. The same goes for an `sslmode` other than `verify-full`.
  - A variable that is still open, also one with a default, can be filled by anyone who adds another file after yours. `seal` checks this for hosts and ports, and warns for `sslmode`. With `--force` your secret goes to the host they choose.
  - With the same hosts, a copy can still have other paths, methods or places for the secret, or `require: false`. That is only the warning. If the policy leaves them open and the first party gives them, there is no warning, unless your binding gives another plain value.
- **Names of fields.** The checksum covers values, not their names or the borders between two neighbouring values. `rap` refuses unknown fields and missing parameters, which finds most changes, but not all. A renamed entry in `metadata` is not found:

```console
$ rap seal --bindings database.yaml -R agent.pub --meta reviewed-by=nobody --output meta.profile.yaml
$ sed 's/reviewed-by/approved-by/' meta.profile.yaml > renamed.profile.yaml
$ rap unseal --profile renamed.profile.yaml --private-key agent.key | grep nobody
  approved-by: nobody
```

- **Everything that is not a secret.** Hosts, paths, user names, metadata, IDs and titles, references, the text of carried policies and the names of secrets are readable. So is the length of each secret, and whether it is empty; `seal` warns of empty ones.
- **Secrets in the wrong place.** `seal` fails if a secret of 8 or more characters is also in a readable field, and names both places. White space around the secret does not count, and a number is found in every usual way to write it: `12345678e9` is also `12345678000000000`, and `0xDEADBEEF12` is `956397711122`. It does not look for shorter ones, nor for the names in a map that is a secret, as [`rap.Secret`](library.md#secrets) can have it. If the text is meant to be there, `--force` writes the profile with a warning:

```console
$ rap seal --bindings database.yaml -R agent.pub --meta note=made-up-password --output note.profile.yaml
rap seal: database.yaml:7: parameters.password: the secret is also in metadata of the profile, where everyone can read it
$ rap seal --bindings database.yaml -R agent.pub --meta note=made-up-password --force --output note.profile.yaml
rap seal: warning: database.yaml:7: parameters.password: the secret is also in metadata of the profile, where everyone can read it
```

- **What happens later.** A recipient keeps access to every profile it was given. To take access away, change the secrets themselves. The output of `unseal` and `render` is not encrypted.
