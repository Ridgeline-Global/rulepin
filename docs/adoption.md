# Adopting Rulepin in an app

Rulepin loads and validates policy. Your app enforces it. This page is the order of work that keeps those two jobs apart. A worked example is in [anchor-integration.md](anchor-integration.md), and an agent skill that follows these steps is in [`skills/integrate-rulepin`](../skills/integrate-rulepin/SKILL.md).

## 1. Decide what administrators may control

For each setting, write down its name, its type and what the app does today. Prefer few policies with clear names: a policy name is a public interface that administrators will type into profiles and scripts, and it cannot be renamed later without breaking their deployments.

## 2. Write the manifest

Create `rulepin.json` next to the code that every process shares. Set `application.id` to the macOS bundle identifier. Check the locations it resolves to:

```sh
rulepin check rulepin.json
```

Override `platforms.linux.file` if `/etc/<id>/policy.json` is not the path you want. If the app already reads policy from somewhere, see [Migrating](#migrating-from-a-home-grown-loader).

## 3. Load once, before anything reads settings

Call `loadPolicy(manifest)` (or `rulepin::load`) early in startup, in one process, and hand the result to the others. In Electron, load in the main process and send `policy.toJSON()` to renderers. Do not let two processes load separately: they would each read the machine and could disagree if the policy changes between the two reads.

## 4. Fail closed

`loadPolicy` throws `PolicyError` when a source exists but cannot be used. Show `error.message` and stop, or start with every setting at its most restrictive value. Never catch the error and continue as unmanaged: that would let anyone who can corrupt the policy switch it off.

## 5. Enforce where settings are resolved and written

- **Reading.** Route every read of a governed setting through one function that calls `policy.resolve(name, userValue, appDefault)`.
- **Writing.** Refuse writes to a setting when `policy.isLocked(name)`, in the code that performs the write. Disabling a control in the user interface is not enforcement: IPC handlers, command line flags, server APIs and imported settings files all reach the same write path.
- **Keep the user's stored value.** Do not overwrite it with the policy's. When the policy is removed, the user's choice should return.

## 6. Show it

Disable locked controls and say that the organization manages them. `policy.origin` tells support staff where the policy came from.

## 7. Test

Use `evaluatePolicy` to drive your settings code with policies as data. Cover at least: unmanaged; a default that the user overrides; a lock whose value is `false`; a write to a locked setting through every write path; removal of a lock restoring the saved value; and a `PolicyError` stopping startup.

## 8. Ship the administrator's files

Run `rulepin generate` in your release build and publish the ADMX, ADML and `policy.schema.json` with your documentation. Add `rulepin check` to CI so the manifest cannot break unnoticed.

## Packaging the native addon

The npm package loads a prebuilt `.node` file for the platform. In an Electron app:

- The addon must stay outside the ASAR archive. With electron-builder, add `**/*.node` to `asarUnpack`; Electron Forge's auto-unpack-natives plugin does the same.
- It uses Node-API, so it does not need rebuilding for each Electron version.
- For a universal macOS build, install both `darwin-arm64` and `darwin-x64` addons.

Until prebuilt packages are published, build the addon on each target platform with `pnpm build`. See [development.md](development.md#packaging-and-release).

## Migrating from a home-grown loader

- If your policy file uses a different shape, convert existing files to the Rulepin document: values users must not change go under `locked`, the rest under `defaults`.
- Run the old and the new loader against the same inputs before switching, and compare the outcome, not the logs.
- Rulepin is stricter than most loaders. Expect differences in: unknown keys (refused), a policy both locked and default (refused), two sources on one platform (refused), symbolic links on the path to a policy file (refused).
- Existing registry value names and preference keys can be kept only if they fit the layout in [platforms.md](platforms.md): one value per policy, named after it.
