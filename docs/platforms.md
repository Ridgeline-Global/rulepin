# Platforms

What Rulepin reads on each platform, how an administrator puts a policy there, how far each path has been verified, and what is missing. The normative rules are in the [specification](../spec/v1/README.md).

| Platform | Source | Verified |
|---|---|---|
| macOS | Preferences forced for the app's domain, read with `CFPreferencesCopyAppValue` and `CFPreferencesAppValueIsForced` | Read real MDM-forced values on a managed Mac (macOS 27, Apple silicon). The generated profile passes `plutil -lint` but has not been installed through an MDM server |
| macOS | Optional root-owned JSON file | Tested on macOS with the current user standing in for root |
| Windows | `HKLM\SOFTWARE\Policies\<Vendor>\<App>`, 64-bit view | The registry reader compiles for `x86_64-pc-windows-msvc` and its interpretation of keys and values is covered by the conformance cases. **Nothing has run on Windows.** The CI workflow imports the generated `.reg` file and reads it back, and has not run yet |
| Ubuntu | Root-owned JSON file | Ran on Ubuntu 24.04 (arm64, in a container): a root-owned `/etc` file read by an ordinary user, and refusals for a world-writable file, a user-owned file, a group-writable directory, a symbolic link, an unreadable file and an unknown policy. The Node package was built and tested on Debian 12 (arm64, in a container) and read the same root-owned file |

Any other platform returns an `unsupported` error.

## macOS

**What is read.** For each policy in the manifest, and for the key `Defaults`, Rulepin asks CFPreferences for the value in the app's domain (the manifest's `application.id`, or `platforms.macos.domain`) and keeps it only if the system reports it as forced. A user's own `defaults write` is never used. Only a device-level profile has been verified; a user-level profile should be reported as forced in the same way.

**How to deploy.** `rulepin generate --policy` writes `macos/<domain>.mobileconfig`. Upload it to the MDM server as a custom profile, or with Jamf and similar tools enter the same keys as custom settings for the domain. A locked policy is a top-level key; defaults go in a dictionary named `Defaults`.

**The optional file.** `platforms.macos.file` names a root-owned JSON policy file for Macs without device management. It follows the Linux rules below. If the file and a profile both hold a policy, the load fails with `conflict`.

Gaps:

- A forced key that the manifest does not declare goes unnoticed at the top level, because macOS adds its own keys to a managed domain and offers no reliable way to list the forced ones. A misspelled policy name in a profile is therefore ignored rather than refused. Unknown names inside `Defaults` are refused. `rulepin check --policy` catches misspellings before a profile is generated.
- Sandboxed apps have not been tested.
- A profile installed by hand on an unmanaged Mac has not been tested.
- The generated profile is unsigned.

## Windows

**What is read.** Values in the policy key lock policies. Values in its `Defaults` subkey set defaults. A list policy is a subkey holding numbered `REG_SZ` values. Names match without regard to case.

**How to deploy.** `rulepin generate` writes `windows/<App>.admx` and `windows/en-US/<App>.adml`. Copy them into the Central Store (`\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions` and its `en-US` folder) or import the ADMX into Intune. Each policy then appears twice in the editor: under *Vendor > App* it locks the setting, and under *Vendor > App > Defaults* it sets a default. For a boolean policy, Enabled writes `true` and Disabled writes `false`. For machines without Group Policy, `windows/<App>.reg` carries one policy and can be imported with `reg import`.

Gaps:

- Not run on Windows, as the table says. The ADMX and ADML are well-formed and their references resolve, but they have not been validated against Microsoft's schema or loaded in the Group Policy editor or Intune.
- Only `HKEY_LOCAL_MACHINE` is read. Per-user policy under `HKEY_CURRENT_USER` is ignored.
- The key's access control list is not examined. Rulepin relies on Windows' default protection of `SOFTWARE\Policies`.
- There is no trusted policy file on Windows. `file` works only with `devTrustCurrentUser`.
- Only an en-US language file is generated.
- A string policy cannot be set to the empty string through the template, and `REG_EXPAND_SZ` and `REG_MULTI_SZ` are refused.

## Linux

**What is read.** One JSON file: `/etc/<application.id>/policy.json`, or `platforms.linux.file`. It must be owned by root, not writable by group or others, reached through no symbolic link, with every directory above it equally protected.

**How to deploy.** `rulepin generate --policy` writes `linux/policy.json`. Install it with the right owner and mode, for example:

```sh
sudo install -D -o root -g root -m 644 linux/policy.json /etc/anchor/policy.json
```

Gaps:

- Verified on Ubuntu 24.04 only. Other distributions should behave the same but have not been run.
- POSIX access control lists and immutable flags are not examined.
- One file per application. There is no drop-in directory and no merging.
- Snap and Flatpak confinement have not been tested; a confined app may not be able to read `/etc`.

## Everywhere

- **Startup snapshot.** Policy is read when the app asks and not watched. A change takes effect at the next launch.
- **All or nothing.** One unknown policy or bad value rejects the whole policy. A policy written for a newer version of the app, using a policy name the older version lacks, stops the older version from starting. Roll out the app before the policy.
- **Loading only.** Rulepin tells the app what is required. The app enforces it in its settings code, its user interface and every path that writes settings.
- **Integers** are 0 to 4294967295. There are no negative or fractional numbers, and no nested or dictionary-valued policies.
