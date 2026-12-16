# API

Both interfaces are the same Rust core. The TypeScript package is a typed wrapper around a native addon; it contains no policy logic of its own.

The model, in either language:

- You pass a **manifest** and get back a **policy**, or an error.
- For each policy name, the organization's value is **locked**, a **default**, or **unset**.
- An unmanaged machine is not an error. It is a policy in which everything is unset.
- An error means a source exists but cannot be used. Treat it as fatal.

## TypeScript

```ts
import { loadPolicy, evaluatePolicy, Policy, PolicyError, ManifestError } from "rulepin";
```

### `loadPolicy(manifest, options?)`

Reads this machine's policy synchronously and returns a `Policy`. Call it once at startup, before settings are read, and keep the result. A policy change takes effect at the next launch.

Throws `PolicyError` when a source is unreadable, untrusted, invalid or in conflict, and `ManifestError` when the manifest is not valid.

| Option | Meaning |
|---|---|
| `file` | Read this JSON policy file instead of the platform's source. The path must be absolute and canonical |
| `devTrustCurrentUser` | Also accept a policy file the current user owns. On Windows, accept a policy file at all. For tests and demos only: with it set, a user can write their own policy |

### The manifest argument

Pass the manifest as an object. Policy names are checked at compile time in both forms below; value types are precise only in the first.

```ts
// Written in TypeScript: get("mode") is "open" | "approval-required" | undefined.
const manifest = {
  rulepin: 1,
  application: { id: "com.example.app", name: "App", vendor: "Example" },
  policies: {
    telemetry: { type: "boolean" },
    mode: { type: "enum", values: ["open", "approval-required"] },
  },
} as const satisfies Manifest;

// Imported from JSON: names are checked, values are boolean | number | string | readonly string[].
import manifest from "./rulepin.json" with { type: "json" };
```

Keeping the manifest in `rulepin.json` lets the command line tool read the same file.

### `Policy`

| Member | Returns |
|---|---|
| `managed` | `true` when the organization set at least one policy |
| `origin` | Where the policy was read from: `{ kind: "macos-managed-preferences", domain }`, `{ kind: "windows-registry", key }` or `{ kind: "file", path }`. `undefined` when unmanaged |
| `get(name)` | The organization's value, locked or default. `undefined` when unset |
| `isLocked(name)` | `true` when the organization requires its value |
| `source(name)` | `"locked"`, `"default"` or `"unset"` |
| `resolve(name, userValue, fallback?)` | The value to use: the locked value, else `userValue`, else the organization's default, else `fallback` |
| `toJSON()` | `{ managed, origin?, policies: { name: { value, source } } }`, suitable for sending to a renderer process |

A `Policy` is frozen. A name that is not in the manifest throws `RangeError`, so a misspelling cannot read as "unset".

Value types by policy type: `boolean` → `boolean`, `integer` → `number`, `string` → `string`, `enum` → the union of its values, `list` → `readonly string[]`.

### `PolicyError`

| Property | Meaning |
|---|---|
| `code` | `"invalid"`, `"conflict"`, `"untrusted"`, `"unreadable"` or `"unsupported"` |
| `message` | A complete sentence that names the source, fit to show an administrator |
| `origin` | The source at fault, when there is one |

The codes are defined in the [specification](../spec/v1/README.md#results).

### `evaluatePolicy(manifest, input)`

Applies the manifest to a source's contents given as data, without touching the machine, and returns a `Policy` or throws as `loadPolicy` does. Use it to test how your app behaves under a given policy on any platform.

```ts
const policy = evaluatePolicy(manifest, {
  kind: "registry",
  key: { values: { telemetry: { type: "REG_DWORD", data: 0 } } },
});
```

`input` is a conformance input: `document`, `registry` or `preferences`. The shapes are in the [specification](../spec/v1/README.md#conformance-cases).

## Rust

```toml
[dependencies]
rulepin = { path = "crates/rulepin" }
```

| Item | Purpose |
|---|---|
| `Manifest::from_json(&str) -> Result<Manifest, ManifestError>` | Parse and validate a manifest |
| `load(&Manifest) -> Result<Policy, PolicyError>` | Read this machine's policy |
| `load_with(&Manifest, &LoadOptions)` | The same, with `file` and `dev_trust_current_user` |
| `evaluate(&Manifest, &Input)` | Apply the manifest to a source's contents given as data |

`Policy`:

| Method | Returns |
|---|---|
| `is_managed()` | `bool` |
| `origin()` | `Option<&Origin>` |
| `get(name)` | `Option<&Value>`, locked or default |
| `is_locked(name)` | `bool` |
| `source(name)` | `Source::Locked`, `Source::Default` or `Source::Unset` |
| `iter()` | Every policy that is set, as `(name, &Value, Source)` |

`Value` is `Boolean(bool)`, `Integer(u32)`, `String(String)` (string and enum policies) or `List(Vec<String>)`, with `as_bool`, `as_integer`, `as_str` and `as_list`. `Policy`, `Value`, `Origin` and `PolicyError` implement `serde::Serialize` in the same shape as `toJSON()` above.

`PolicyError` has `code: ErrorCode`, `message: String` and `origin: Option<Origin>`.

The Rust `Policy` does not check names against the manifest: `get("typo")` returns `None`. There is no `resolve`; combine `get`, `is_locked` and the user's value as in [getting-started.md](getting-started.md#2-load-the-policy-at-startup).

`Manifest` also exposes what it resolved: `application()`, `policies()`, `policy(name)`, `macos_domain()`, `macos_file()`, `windows_key()` and `linux_file()`.

## Other languages

The core has no dependency on Node. A binding needs two functions, `load` and `evaluate`, both of which can pass JSON text across the boundary as `packages/node/src/lib.rs` does in about 40 lines. Run the [conformance cases](../spec/v1/README.md#conformance-cases) through `evaluate` to prove the binding.
