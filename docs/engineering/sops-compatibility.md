# SOPS compatibility

`rap` writes the SOPS format itself, in [internal/sopsfile/format.go](../../internal/sopsfile/format.go). This page says how [internal/sopscompat/](../../internal/sopscompat/) proves with the real `sops` program that the result is right, what the limits are, and what to do when a case fails.

## The guarantee

- `sops` decrypts every kind of file that `rap` writes, to the values that `rap unseal` gives.
- Exactly the intended fields are encrypted, and no secret can be read in the file, unless the caller of `Seal` accepted a `ReadableSecretError`.
- What SOPS cannot represent, `rap` refuses to write.
- `rap` opens the profiles that `sops` writes and can open itself, except for the text `<<` (see [Known limits](#smaller-ones)), and refuses every changed file that `sops` refuses.

The judges are `sops` and the YAML library, never the encryption code of `rap`.

## How a file is judged

Decided by the user: `sops` must read our file correctly and convert it to the same file we would have without encryption. `expectSame` in `sops_test.go` checks for every file:

1. The YAML library: exactly the intended fields are encrypted, all others have the same value, type and order.
2. `sops decrypt --output-type json`, and `sops decrypt` where the library writes right YAML, give the sealed names, values and order.
3. `sops decrypt` gives, byte by byte, what `sops` writes for the document without encryption. `sops encrypt` with a rule that matches no name makes that text; the field `sops` is cut off. It passes the same reader and writer once, so the bytes also show what 2 does not: comments, a time that became a text, and changes in texts that the library writes wrongly.
4. `rap` reads the sealed values in its own file and in the one that `sops` encrypts. Where `sops` changes the document in its own file, `rap` must read the same as `sops` in it. Such a change without a known reason is a failure.

`sops` drops the styles and quotes of the input, with and without encryption, so a change in these is not found.

## Run it

```sh
go test ./internal/sopscompat
```

| Variable | Effect |
| --- | --- |
| `RAP_REQUIRE_SOPS=1` | A missing `sops` is a failure. Without it the specs are skipped. |
| `RAP_SOPS=/path/to/sops` | Tests with another program than the `sops` in `PATH`, for example a new version. |
| `RAP_SOPS_RANDOM=2000` | Number of random files; 20 times as many random changes are tried. The default is 100. |

A failure prints the seed of the random files. `-args -ginkgo.seed={seed}` repeats them. In CI the suite is the job "SOPS compatibility", which releases need too.

## What it covers

| File | Cases |
| --- | --- |
| `files_test.go` | Profiles made with `Engine.Seal`: every core policy, exact places of a token in the path, resolved policies, partial profiles, chains of two and three and what `rap unseal` makes of them, carried policies, IDs and titles of policies, metadata of every type, bindings made in code with `rap.Secret`, seals forced with `OnRisk`, `encoding: yaml`, no, one and several secrets, one and several recipients with ordinary and hybrid keys. |
| `format_test.go` | No, one and many encrypted elements on every level; names like `secretValue`; about 110 kinds of text as a secret, a value and a name; every character of Unicode's first plane (surrogates are none); every YAML type and spelling; block styles, comments, order. |
| `refused_test.go` | What cannot be sealed. |
| `reverse_test.go` | The content of every kind of file, chains included, encrypted by `sops`; files by `rap` after `sops rotate`; changed files, by hand and at random. The table names the known differences between `rap` and `sops`. |
| `random_test.go` | Random documents. |
| `output_test.go` | The known limits below that are faults of `sops`. |
| `completeness_test.go` | Fails if the profile document gets a field, `rap` a core policy, or the code a second place that encrypts, without a case here. |

A new kind of file or field needs a case in `kindsOfFiles` in `files_test.go`; a new kind of value needs one in `format_test.go`. A chain also needs `want`, the result of `rap unseal`. Where `sops` or `rap` cannot open the content in a file by `sops`, the case says so in `bySops`; the spec fails if that is not true, so no case ends early unseen.

## Known limits

### sops decrypt writes some texts as wrong YAML

The file is right, and `rap unseal` and `sops decrypt --output-type json` give the exact text. The YAML library that `sops` writes its result with fails for a text that contains a line break and starts with white space. The same happens to files that only `sops` touched.

| The text starts with | `sops decrypt` | `sops --indent 2 decrypt` |
| --- | --- | --- |
| a tab | `null` instead of the text, without an error | the same |
| a space or a line break | invalid YAML, or a text without its first spaces, without an error | right |

Not affected are texts that the library puts in quotes: without a line break, of line breaks only, with a space before a line break or at the end, or with a carriage return, a control character or an emoji.

Decided: this limit stays and is documented; the [user guide](../user-guides/profiles.md#two-parties) tells to use `--output-type json`. The cause is in the library, so only `encoding: yaml` for these texts could avoid it: the secret would then be YAML in quotes on one line, which `sops` writes correctly but users have to decode.

### Smaller ones

- `sops decrypt` writes `1.0` as `1`.
- `sops` cannot write `.inf` and `.nan` as JSON.
- `sops` changes some names when it encrypts a file itself, without an error: a name that starts with line breaks followed by `#`, such as `"\n\n#"`, or with spaces and ends with a line break, in a map that is an item of a list. `"\n\n#"` becomes an empty name and a comment. The cause is the one above. The file by `rap` is right, and `sops` reads it correctly.
- `sops` cannot open its own file if a readable value is `-0.0`, a name is `<<`, or a readable text is one of those above: with a tab first anywhere, with a space or a line break first as an item of a list or in a map that is one. It opens the files that `rap` writes with them.
- `rap` cannot open a file that `sops` wrote if a readable text in it, such as a title or an entry of `metadata`, is `<<`: `sops` writes it as `!!merge <<`, a merge key, and opens that itself. In a file by `rap` it is fine.
- `rap` seals no field called `secretValue` outside the secrets of a binding, such as in metadata: SOPS goes by the name and would encrypt it.
- `rap` refuses numbers that are not plain decimal ones. In `metadata` it still reads `0x1F`, `.inf` and `.nan`, because cases of the suite have them there.
- `rap` is stricter than `sops`: it refuses YAML aliases, unknown fields, other key types and other SOPS settings.
- SOPS protects neither names, types, empty values nor the borders between values. Both programs accept such changes, as far as the profile stays valid.

## When a case fails

Report it to the user: the case, what `sops` said, the version, the reason, and the possible fixes. Never weaken, change or skip a case to make it pass. A case changes only when the user decides so.

| Sign | Usual cause | Fix |
| --- | --- | --- |
| Many cases fail with a new `sops`, none with the old one | SOPS changed the format | Read its release notes and compare `aes/cipher.go`, `sops.go` and `stores/yaml/store.go` with `format.go`. Follow the change, or stay with the old version and tell users which versions work. |
| "a value has another type in the sealed file" | `walkNode` changed the tag of a value | Correct `walkNode`: only secrets change. |
| "MAC mismatch" for one kind of value | `readable` in `format.go` hashes it differently from `ToBytes` in SOPS, or the YAML library wrote it differently from how it was read | Correct `readable`, or `keepText` for texts. |
| "Could not decrypt value" | The path in `walkNode`, the nonce or the tag | Compare with `walkBranch` and `Encrypt` in SOPS. |
| "other fields are encrypted than intended" | A field was renamed, or has the name `secretValue` | Correct the document; `EncryptedRegex` and `walkNode` must agree. |
| "sops decrypt and rap unseal give different values" | `Unseal` leaves something out or changes it | Correct `Unseal` in package `rap`. |
| "sops makes another file of a file by rap than of the document without encryption" | `rap` lost or moved a comment, or changed a text; the output shows both files | Correct `walkNode` or `keepText`. |
| "sops changes a document when it encrypts it" or "sops cannot decrypt its own file", for a reason that is not known | A fault of `sops` in its own file that `survives` does not predict | Find the reason. Add it to this page and the specs with the user's consent. |
| `output_test.go` fails | `sops` has another YAML library | If its output is right now, correct `survives` and this page with the user's consent. |
| `completeness_test.go` fails | The profile document changed | Add a case, then the entry in the test. |

## Update the sops version

1. Try the new program: `RAP_SOPS=/path/to/sops go test ./internal/sopscompat`.
2. Change the version in `go.mod`, `version` in `internal/sopsfile/sopsfile.go`, `install-tool.sh` with both checksums, and the install command in [AGENTS.md](../../AGENTS.md). A spec compares the first two.
3. Run the suite with `RAP_SOPS_RANDOM=2000`, then all tests.
