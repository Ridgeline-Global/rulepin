---
name: integrate-rulepin
description: Add organization-managed policy (MDM configuration profiles, Windows Group Policy, a root-owned file on Linux) to a desktop app with Rulepin. Use when asked to add managed settings, enterprise policy or admin-locked settings to an Electron, Node or Rust desktop app, or to add a new setting that administrators can lock.
---

# Integrate Rulepin

Rulepin loads and validates policy at startup. The app enforces it. Keep those two jobs apart.

## Before writing code, find out

- The vendor name, app name and macOS bundle identifier.
- Which settings administrators may control, and each one's type.
- Where settings are resolved today, and every path that writes them: UI, IPC, command line, server API, settings import.
- Which processes start independently. One of them loads the policy; the others receive it.

## Steps

1. **Write `rulepin.json`** in code every process shares.
   - `application.id` is the bundle identifier; `name` and `vendor` become the Windows key `SOFTWARE\Policies\<vendor>\<name>`.
   - One entry per setting under `policies`, with `type` (`boolean`, `string`, `integer`, `enum`, `list`), a `title` and a `description`. Administrators see the title and description.
   - Policy names are permanent. Choose them as carefully as a public API.
   - Set `platforms.linux.file` if `/etc/<id>/policy.json` is not wanted.
2. **Validate it**: `rulepin check rulepin.json`. Fix every error; do not loosen the manifest to pass.
3. **Load once, early.** Call `loadPolicy(manifest)` (TypeScript) or `rulepin::load(&manifest)` (Rust) before settings are read or a window opens. Pass the result to other processes (`policy.toJSON()`); do not load again elsewhere.
4. **Fail closed.** `loadPolicy` throws `PolicyError`. Show `error.message` and stop, or run with the most restrictive values. Never catch it and continue as unmanaged.
5. **Enforce in the settings code.**
   - Read each governed setting through `policy.resolve(name, userValue, appDefault)`.
   - Reject writes when `policy.isLocked(name)`, in the function that performs the write, so IPC and API callers are refused too.
   - Keep the user's stored value. It returns when the policy is removed.
6. **Show it.** Disable locked controls and label them as managed by the organization.
7. **Test with `evaluatePolicy`**: unmanaged; a default the user overrides; a lock whose value is `false`; a write to a locked setting through each write path; removing the lock restores the saved value; a `PolicyError` stops startup.
8. **Generate administrator files**: `rulepin generate rulepin.json --out <dir>`, and publish the ADMX, ADML and `policy.schema.json` with the app's documentation.
9. **Package the addon** (Electron): keep `**/*.node` outside the ASAR archive.

## Rules

- Do not catch a load error and continue as unmanaged.
- Do not pass `devTrustCurrentUser` or `file` outside tests and demos.
- Do not read policy from the user's own preferences, `HKCU`, the home directory or environment variables.
- Do not parse policy files or the registry yourself, and do not reimplement Rulepin's checks in the app's language.
- Do not rename or remove a policy that has shipped. Add a new one.
- When adding a policy, update the manifest, the settings resolver, the write path, the tests and the generated administrator files in the same change.

## Report

Say which platforms were run for real and which were only tested with `evaluatePolicy`. Rulepin's own gaps are in `docs/platforms.md`.
