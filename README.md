# Rulepin

**Give IT control over the settings your desktop app already has.**

Define a setting once. Rulepin reads it from macOS configuration profiles, Windows Group Policy, or a Linux policy file. Admins can suggest a default or lock a value without overwriting the user's saved preference.

## Try it

From a checkout with [Rust, Node.js and pnpm](docs/getting-started.md#requirements):

```sh
pnpm install
pnpm build
pnpm demo
```

The [Anchor demo](examples/anchor) uses a sample policy. The user enabled browser access, but IT locked it off. The app gets `false` and the saved preference stays `true`.

## Use it in your app

```ts
import { loadPolicy } from "rulepin";

const policy = loadPolicy({
  rulepin: 1,
  application: { id: "com.example.app", name: "App", vendor: "Example" },
  policies: { browserAccess: { type: "boolean" } },
});

const savedPreference = true;
const browserAccess = policy.resolve("browserAccess", savedPreference);
const disableToggle = policy.isLocked("browserAccess");
```

Use the resolved value wherever your app grants access. The [CLI](docs/cli.md) generates deployment files for IT from the same policy definitions.

[Get started](docs/getting-started.md) · [Documentation](docs/README.md) · [Agent skill](skills/integrate-rulepin/SKILL.md) · [MIT license](LICENSE)
