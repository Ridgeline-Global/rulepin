# Getting started

Rulepin lets a desktop app find out, once at startup, what the organization that manages the machine requires of it. The app ships a manifest that declares its policies. Rulepin reads the place administrators already use on each platform and returns typed values, each marked as locked or as a default.

Nothing is published yet. Until it is, build from a checkout.

## Requirements

- Rust (stable) with Cargo
- Node.js 22.18 or later and pnpm, for the TypeScript package. The tests run TypeScript directly, which needs that version. The built package declares Node 20 or later but has only been run on Node 26

## Build and test

```sh
pnpm install
pnpm build        # compiles the Rust core into a Node addon, then the TypeScript wrapper
pnpm test         # the Node tests, including the shared conformance cases
cargo test -p rulepin -p rulepin-cli
```

## Try the example

The repository carries a manifest and a sample policy for Anchor in [`examples/anchor`](../examples/anchor).

```sh
pnpm example                                   # reads this machine's real policy source
pnpm --filter rulepin-example-anchor demo      # reads examples/anchor/policy.json instead
```

The second command prints:

```
status: managed by file …/examples/anchor/policy.json
organization: Example Corp
defaultRuntimeMode: "full-access" (policy: default, saved: "full-access")
enableAgentBrowserAccess: false (policy: locked, saved: true)
```

The same through the command line tool:

```sh
cargo run -p rulepin-cli -- check examples/anchor/rulepin.json --policy examples/anchor/policy.json
cargo run -p rulepin-cli -- inspect examples/anchor/rulepin.json
```

## Use it in an app

### 1. Write a manifest

Save this as `rulepin.json`. The full format is in the [specification](../spec/v1/README.md).

```json
{
  "rulepin": 1,
  "application": { "id": "com.example.app", "name": "App", "vendor": "Example" },
  "policies": {
    "telemetry": { "type": "boolean", "title": "Send telemetry" },
    "mode": { "type": "enum", "values": ["open", "approval-required"] }
  }
}
```

### 2. Load the policy at startup

TypeScript, in the Electron main process or any Node process:

```ts
import { loadPolicy, PolicyError } from "rulepin";
import manifest from "./rulepin.json" with { type: "json" };

let policy;
try {
  policy = loadPolicy(manifest);
} catch (error) {
  if (error instanceof PolicyError) {
    // The app cannot tell whether it is managed. Stop here.
    console.error(error.message);
    process.exit(1);
  }
  throw error;
}

const telemetry = policy.resolve("telemetry", userSettings.telemetry, true);
if (policy.isLocked("telemetry")) {
  // Disable the control and refuse writes to this setting.
}
```

Rust:

```rust
let manifest = rulepin::Manifest::from_json(include_str!("../rulepin.json"))?;
let policy = rulepin::load(&manifest)?; // Err: stop, do not run as unmanaged

let telemetry = match policy.get("telemetry") {
    Some(value) if policy.is_locked("telemetry") => value.as_bool().unwrap(),
    organization_default => user_choice
        .or(organization_default.and_then(|value| value.as_bool()))
        .unwrap_or(true),
};
```

### 3. Give administrators their files

```sh
cargo run -p rulepin-cli -- generate rulepin.json --out admin
```

This writes a Group Policy template and a JSON Schema for the policy file. With `--policy policy.json` it also writes a macOS configuration profile, a Linux policy file and a `.reg` file holding that policy. See [cli.md](cli.md).

## Where to go next

- [api.md](api.md): the TypeScript and Rust interfaces
- [platforms.md](platforms.md): what is read on each platform, how administrators deploy it, and what is missing
- [adoption.md](adoption.md): adding Rulepin to an existing app
- [cli.md](cli.md): the `rulepin` command
- [development.md](development.md): repository layout, tests, packaging and release
