# Development

| Path | Contents |
| --- | --- |
| `crates/rulepin` | The core. `read.rs` finds and assembles a policy, `machine.rs` touches the system, `docs.rs` generates the documentation |
| `crates/rulepin-cli` | The `rulepin` command |
| `packages/node` | The npm package: a napi-rs addon and its types |
| `spec/cases.json` | What each source must read as. The Rust tests, the Node tests and Anchor's tests all run it |

## Build and test

Needs Rust, Node.js 26 and pnpm.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p rulepin -p rulepin-cli
pnpm install && pnpm build && pnpm typecheck && pnpm test
```

To check the Windows code from another platform:

```sh
rustup target add x86_64-pc-windows-msvc
cargo clippy -p rulepin -p rulepin-cli --all-targets --target x86_64-pc-windows-msvc -- -D warnings
```

## Changing what is read

Anchor keeps the reader rulepin replaced, and its tests run every case in `spec/cases.json` through both. The outcome must be the same, down to the error's wording and the order of keys, which Anchor's policy fingerprint depends on.

1. Add or change a case in `spec/cases.json`.
2. Change `read.rs` until the tests pass.
3. Run Anchor's `packages/shared/src/rulepinPolicy.test.ts` against the new build.

When an Anchor upstream sync changes its reader, that test fails until rulepin follows.

## Release

Nothing is published yet. The npm package is one main package, `rulepin`, and one per platform that holds only the `.node` file. In `packages/node`:

1. Download the `bindings-*` artifacts of the CI run for the release commit into `artifacts/`.
2. `pnpm build`, so that `dist`, `binding.cjs` and `cases.json` exist.
3. `pnpm exec napi create-npm-dirs`
4. `pnpm exec napi artifacts --output-dir artifacts`. It stops when a platform is missing.
5. `pnpm exec napi pre-publish -t npm` publishes the platform packages.
6. `pnpm publish` publishes the main package.

Steps 5 and 6 have never been run. The version is in `Cargo.toml` and `packages/node/package.json`.
