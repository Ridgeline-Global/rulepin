# The `rulepin` command

A Rust binary for developers and administrators. Build it with `cargo build --release -p rulepin-cli`; the binary is `target/release/rulepin`. From a checkout, `cargo run -p rulepin-cli -- <arguments>` does the same.

Exit codes: 0 on success, 1 when a manifest or policy is rejected or a file cannot be read or written, 2 for wrong arguments.

## `rulepin check <manifest> [--policy <file>]`

Validates a manifest and prints where each platform will look.

```
$ rulepin check examples/anchor/rulepin.json --policy examples/anchor/policy.json
manifest ok: Anchor (com.ridgelineapplied.anchor) by Ridgeline
  policies: 3
  macOS:    forced preferences for com.ridgelineapplied.anchor
            or the root-owned file /Library/Application Support/Anchor/policy.json
  Windows:  HKLM\SOFTWARE\Policies\Ridgeline\Anchor
  Linux:    /etc/anchor/policy.json
policy ok: examples/anchor/policy.json
  defaultRuntimeMode        default  "approval-required"
  enableAgentBrowserAccess  locked   false
  organization              locked   "Example Corp"
```

`--policy` validates a JSON policy document against the manifest. It checks content only, not file ownership. Run it in CI on every policy file before deployment.

## `rulepin inspect <manifest> [--file <file>] [--dev-trust-current-user] [--json]`

Loads the policy exactly as the application would on this machine and prints the result. Use it on a managed machine to see what the application will see, and why a policy was refused.

```
$ rulepin inspect examples/anchor/rulepin.json
application: Anchor (com.ridgelineapplied.anchor)
status:      managed by file /etc/anchor/policy.json
  defaultRuntimeMode        default  "approval-required"
  enableAgentBrowserAccess  locked   false
  organization              locked   "Example Corp"
```

When the load fails it prints the error code and message and exits with 1:

```
status:      error (untrusted)
  file /etc/anchor/policy.json: it is writable by group or others (mode 666)
```

| Flag | Meaning |
|---|---|
| `--file <file>` | Read this policy file instead of the platform's source |
| `--dev-trust-current-user` | Accept a policy file you own. Without it, `--file` on a file you created reports `untrusted` |
| `--json` | Print `{ managed, origin, policies }`, or `{ error: { code, message, origin } }` |

## `rulepin generate <manifest> --out <dir> [--policy <file>]`

Writes the files administrators deploy.

| File | Needs `--policy` | Purpose |
|---|---|---|
| `windows/<App>.admx`, `windows/en-US/<App>.adml` | no | Group Policy template. Each policy appears twice: under the application's category it locks the setting, under "Defaults" it sets a default |
| `policy.schema.json` | no | JSON Schema for this application's policy file, for editors and CI |
| `macos/<domain>.mobileconfig` | yes | Configuration profile that forces the policy, for an MDM server |
| `linux/policy.json` | yes | The policy file, to install root-owned at the manifest's Linux path |
| `windows/<App>.reg` | yes | The policy as a registry file, for machines without Group Policy. It replaces the application's whole policy key |

The profile's identifiers are derived from the preference domain, so a regenerated profile replaces the earlier one when installed. The profile is unsigned.

[`examples/anchor/admin`](../examples/anchor/admin) holds this command's output for the Anchor example. A test fails when those files are stale; regenerate them with:

```sh
cargo run -p rulepin-cli -- generate examples/anchor/rulepin.json --policy examples/anchor/policy.json --out examples/anchor/admin
```
