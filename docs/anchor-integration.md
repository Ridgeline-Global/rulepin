# Example: Anchor

Anchor already loads managed policy through one shared function, `readManagedPolicy`, which serves both the Electron main process and the standalone server. This page describes how Rulepin would replace the reading half of that function. It is a plan and a runnable example; nothing in Anchor has been changed, and the Anchor repository was not consulted while writing it, so the two setting names below are stand-ins taken from Anchor's sample policy.

| Stays in Anchor | Moves to Rulepin |
|---|---|
| Settings resolution and the locked-setting interface | Finding and reading the source on each platform |
| Server-side enforcement on writes | Type checks against the manifest |
| The client summary sent to renderers | File trust checks |
| | Unmanaged / managed / error, including conflicts |
| | Generating the ADMX, the profile and the Linux file |

## The example

[`examples/anchor/rulepin.json`](../examples/anchor/rulepin.json) is Anchor's manifest. It resolves to the locations Anchor uses today:

| Platform | Source |
|---|---|
| macOS | Managed domain `com.ridgelineapplied.anchor`, or the root-owned file `/Library/Application Support/Anchor/policy.json` |
| Windows | `HKLM\SOFTWARE\Policies\Ridgeline\Anchor` |
| Linux | `/etc/anchor/policy.json` |

[`examples/anchor/print-policy.ts`](../examples/anchor/print-policy.ts) loads the policy and resolves each setting against a saved user choice. [`examples/anchor/admin`](../examples/anchor/admin) holds the generated administrator files for the sample policy.

```sh
pnpm install && pnpm build
pnpm example                                 # this machine's real source
pnpm --filter rulepin-example-anchor demo    # the sample policy.json, trusted for the demo
```

## Steps

1. Add every setting from Anchor's v1 policy schema to the manifest, with its real name and type. An organization name, if Anchor shows one, is a `string` policy like any other.
2. In `readManagedPolicy`, call `loadPolicy(manifest)` once and translate the result into the type its callers expect. Map a thrown `PolicyError` to the existing error result.
3. Replace lookups of `{ value, locked }` pairs with `policy.get(name)` and `policy.isLocked(name)`, or with `policy.resolve(name, savedValue, appDefault)` where settings are resolved.
4. Have the standalone server load the same way. It no longer needs an injected registry reader: the addon reads the registry itself.
5. Replace Anchor's hand-written administrator templates with `rulepin generate` in the release build.
6. Keep `**/*.node` out of the ASAR archive (see [adoption.md](adoption.md#packaging-the-native-addon)).

## What changes for administrators

Anchor's current policy document and Rulepin's differ. Existing deployments must be converted before the switch.

| Anchor v1 | Rulepin |
|---|---|
| `{ "schemaVersion": 1, "settings": { "x": { "value": v, "locked": true } } }` | `{ "rulepin": 1, "locked": { "x": v } }` |
| `"locked": false` | The value goes under `"defaults"` |
| `"organization": "Example Corp"` at the top level | A policy named `organization` |
| Windows: a `Policy` `REG_SZ` holding the whole document as JSON | Not supported. One registry value per policy |
| Windows: `C:\Program Files\Anchor\policy.json` | Not supported. Windows policy comes from the registry only |
| Windows: individual Group Policy values, whatever their current names | One value per policy, named after it. A value in the key locks; the same value under `Defaults` sets a default |

## Check before switching

Compare each of these against `readManagedPolicy` and its tests.

- On macOS, a profile and the fallback file both holding a policy is a conflict, even when their contents match.
- Only the `com.ridgelineapplied.anchor` domain is read. A `.local` variant is never consulted.
- A registry key with no values counts as unmanaged, and so does a policy file with no policies in it.
- A policy file must be reached without symbolic links and sit under directories only root can write to.
- A misspelled key in a macOS profile is ignored, not refused (see [platforms.md](platforms.md#macos)).
- Policy is read once. Both entry points must use the same result.
