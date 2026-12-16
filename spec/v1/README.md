# Rulepin specification, version 1

This directory defines Rulepin independently of any programming language: the manifest an application ships, the policy an administrator deploys, where that policy lives on each platform, and what a conforming loader must return.

| File | What it is |
|---|---|
| [manifest.schema.json](manifest.schema.json) | JSON Schema for the manifest |
| [policy.schema.json](policy.schema.json) | JSON Schema for the policy document (the Linux policy file) |
| [conformance/manifest-cases.json](conformance/manifest-cases.json) | Manifests a loader must accept or reject |
| [conformance/policy-cases.json](conformance/policy-cases.json) | Source contents and the result a loader must produce |

The version is the integer in `"rulepin": 1`. It appears in every manifest and every policy document. A loader rejects any other value.

## Manifest

The manifest names the application and declares its policies. It is JSON, validated by `manifest.schema.json` plus the rules marked "not in the schema" below.

```json
{
  "rulepin": 1,
  "application": { "id": "com.example.app", "name": "App", "vendor": "Example" },
  "policies": {
    "telemetry": { "type": "boolean", "title": "Send telemetry" },
    "mode": { "type": "enum", "values": ["open", "approval-required"] },
    "retries": { "type": "integer", "minimum": 0, "maximum": 5 },
    "homepage": { "type": "string" },
    "allowedHosts": { "type": "list" }
  }
}
```

- `application.id` is a reverse-DNS identifier with at least two segments of ASCII letters, digits and hyphens.
- `application.name` and `application.vendor` are 1 to 64 characters, with no control characters, none of `\ / : * ? " < > |`, no surrounding whitespace and no trailing dot.
- A policy name is 1 to 64 ASCII letters and digits and starts with a letter.
- Not in the schema: two policy names must not differ only by case; no name may equal `Defaults` or start with `Payload`, in any case; an integer's `minimum` must not exceed its `maximum`; a Windows key must not be under `SOFTWARE\Policies\Microsoft`.
- Unknown keys anywhere in the manifest are an error.

### Policy types

| `type` | Value | Extra keys |
|---|---|---|
| `boolean` | `true` or `false` | |
| `string` | Any string, including the empty string | |
| `integer` | A whole number from 0 to 4294967295 | `minimum`, `maximum` (inclusive; default to the full range) |
| `enum` | One of the listed strings, compared exactly | `values` (required, 1 or more, unique, each 1 to 255 characters) |
| `list` | A list of strings, in order | |

Every policy may also carry a `title` and a `description` for administrators.

### Locations

Each platform has one location, derived from `application` unless `platforms` overrides it.

| Platform | Location | Default | Override |
|---|---|---|---|
| macOS | Preference domain | `application.id` | `platforms.macos.domain` |
| macOS | Optional policy file | none | `platforms.macos.file` |
| Windows | Key under `HKEY_LOCAL_MACHINE` | `SOFTWARE\Policies\<vendor>\<name>` | `platforms.windows.key` |
| Linux | Policy file | `/etc/<application.id>/policy.json` | `platforms.linux.file` |

## Locked values and defaults

An administrator sets each policy at one of two levels:

- **Locked.** The organization requires the value. The application uses it and refuses the user's changes.
- **Default.** The organization suggests the value. The application uses it until the user chooses otherwise.

A policy the administrator did not set is **unset**. Setting one policy at both levels is a `conflict` error.

## Sources

### Policy document (Linux, and the optional macOS file)

Strict JSON in UTF-8, at most 1 MiB. A leading byte order mark is ignored. Comments, trailing commas and duplicate keys are errors.

```json
{
  "rulepin": 1,
  "locked": { "telemetry": false },
  "defaults": { "mode": "approval-required" }
}
```

- `rulepin` is required. `locked`, `defaults` and `$schema` are optional. Any other top-level key is an error.
- Policy names are case-sensitive.
- An integer must be written without a fraction or exponent.

The file must be one that only an administrator could have written:

- It is a regular file owned by uid 0 and not writable by group or others.
- The path is absolute and canonical: no component is a symbolic link, `.` or `..`.
- Every directory above it is owned by uid 0 and not writable by group or others. A directory with the sticky bit may be writable by others.

A file that does not exist means no policy. A file that exists and fails any check is an error.

### Windows registry

The loader reads the 64-bit view of the key in `HKEY_LOCAL_MACHINE`.

- A value in the key locks the policy of that name. The same value in the `Defaults` subkey sets a default.
- Value names and subkey names are matched to policy names without regard to case.

| Policy type | Registry form |
|---|---|
| `boolean` | `REG_DWORD` of 0 or 1 |
| `integer` | `REG_DWORD` |
| `string`, `enum` | `REG_SZ` |
| `list` | A subkey named after the policy, with one `REG_SZ` value per item, named `1`, `2`, `3` and so on. Items are ordered by number. Numbers need not be contiguous |

A missing key, or a key with no values, means no policy. A subkey that holds no values at any depth is ignored whatever its name. Any other unknown value or subkey is an error.

### macOS managed preferences

The loader reads the preference domain and uses only values the system reports as forced, which is what a configuration profile produces.

- A forced key named after a policy locks it.
- A forced dictionary named `Defaults` holds defaults, keyed by policy name.
- Names are case-sensitive.

| Policy type | Property list form |
|---|---|
| `boolean` | `<true/>` or `<false/>` |
| `integer` | `<integer>` |
| `string`, `enum` | `<string>` |
| `list` | `<array>` of `<string>` |

The system adds its own keys to a managed domain, such as `PayloadUUID`, so a loader asks only for the names in the manifest and for `Defaults`. A forced key the manifest does not declare is therefore not detected at the top level. Unknown names inside `Defaults` are an error. The conformance cases give the loader a complete dictionary, and there an unknown top-level key is an error too.

## Results

A load produces either a policy or an error.

A **policy** lists each policy the administrator set, with its value and whether it is `locked` or a `default`. When none is set the machine is unmanaged, which is a normal result and not an error.

An **error** means the application cannot tell whether it is managed. It must stop or run with its most restrictive settings. It must never continue as if unmanaged.

| Code | When |
|---|---|
| `invalid` | Malformed JSON, a wrong version, an unknown policy, a value of the wrong type or out of range, a file over 1 MiB |
| `conflict` | A policy set both as locked and as a default, or two sources on one platform both holding a policy |
| `untrusted` | A policy file someone other than an administrator could have written |
| `unreadable` | A source exists but reading it failed |
| `unsupported` | The platform has no source |

One bad value rejects the whole policy. A loader does not apply the valid part.

When a platform has two sources (macOS with `platforms.macos.file`), the loader reads both. An error in either is an error. Both holding a policy is a `conflict`, even if they agree.

## Conformance cases

Both files are JSON objects with a `cases` array. Every case has a `name`.

`manifest-cases.json`: accept `manifest` exactly when `valid` is true. `schemaValid` appears where `manifest.schema.json` alone gives a different answer, because the rule is not expressible in JSON Schema.

`policy-cases.json`: apply the file's top-level `manifest` to each case's `input` and compare with `expect`.

| `input.kind` | Other keys | Meaning |
|---|---|---|
| `document` | `text` | The text of a policy document. File trust is not part of these cases |
| `registry` | `key` | The policy key as `{ "values": { name: { "type", "data" } }, "subkeys": { name: key } }`, or `null` for a missing key. `type` is a registry type name such as `REG_DWORD`; `data` is a number for `REG_DWORD` and a string for `REG_SZ` |
| `preferences` | `forced` | The forced keys of the domain, as JSON |

`expect` is either `{ "policies": { name: { "value", "source" } } }`, where an empty object means unmanaged, or `{ "error": code }`. Error messages are not part of the specification.

The Rust core runs these cases in `crates/rulepin/tests/conformance.rs`, and the Node binding runs them in `packages/node/test/conformance.test.ts`.
