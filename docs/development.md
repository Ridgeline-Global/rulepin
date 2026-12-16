# Development

## Layout

| Path | Contents |
|---|---|
| `crates/rulepin` | The core library: manifest, sources, trust checks, results. Published to crates.io as `rulepin` |
| `crates/rulepin-cli` | The `rulepin` command and the generators for ADMX, ADML, `.mobileconfig`, `.reg` and the policy schema |
| `packages/node` | The npm package `rulepin`: a napi-rs addon (`src/lib.rs`) and its typed wrapper (`lib/index.ts`) |
| `spec/v1` | The specification, JSON Schemas and conformance cases |
| `examples/anchor` | Manifest, sample policy, generated administrator files and a runnable script |
| `skills/integrate-rulepin` | An agent skill for adding Rulepin to an app |
| `docs` | This documentation |

All policy logic lives in `crates/rulepin`. The command line tool and the Node package call it; neither parses or validates policy itself. Keep it that way: a second implementation would have to be kept in step by hand.

Inside the core, each source has a pure half that turns a store's contents into locked values and defaults (`sources/document.rs`, `sources/registry.rs`, `sources/preferences.rs`) and, where it applies, a half that reads the real store (`read_trusted`, `read_key`, `read_forced`). `policy.rs` checks the values against the manifest. `lib.rs` chooses the sources for the platform and applies the fail-closed rules.

## Build

```sh
cargo build                 # core, command line tool and addon crate
pnpm install
pnpm build                  # release build of the addon, then tsc
```

`pnpm build` writes three generated files into `packages/node`: `rulepin.<platform>.node`, `binding.cjs` (the loader) and `binding.d.cts`. They are ignored by git.

## Test

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p rulepin -p rulepin-cli
pnpm typecheck
pnpm test
```

| Suite | Covers |
|---|---|
| `crates/rulepin/tests/conformance.rs` | Every case in `spec/v1/conformance`, and that the two JSON Schemas agree with the loader |
| `crates/rulepin/tests/file.rs` | Real files: ownership, modes, sticky directories, symbolic links, size, encoding, the manifest's platform file, and an unmanaged machine through the real platform source |
| `crates/rulepin/src` unit tests | Duplicate-key rejection; conversion of CoreFoundation values (macOS only) |
| `crates/rulepin-cli/tests/cli.rs` | The binary end to end: generated files match `examples/anchor/admin`, the ADMX and ADML parse and their references resolve, the profile passes `plutil`, the Linux file reads back, exit codes |
| `packages/node/test` | The conformance cases through the addon, the typed API, immutability, error mapping |

`pnpm typecheck` also proves the types: the tests contain `@ts-expect-error` lines that fail the check if a misspelled policy name compiles.

File tests run as an ordinary user by passing `dev_trust_current_user`, which accepts the current user where root is normally required. They chmod their own temporary directories, so they pass under any umask.

To check that the Windows code compiles from another platform:

```sh
rustup target add x86_64-pc-windows-msvc
cargo check -p rulepin -p rulepin-cli --target x86_64-pc-windows-msvc
```

### Changing behavior

1. Change the specification in `spec/v1/README.md` first.
2. Add or change conformance cases. The case files are plain JSON, edited by hand.
3. Change the core until both the Rust and the Node conformance suites pass.
4. If the manifest format changed, update `manifest.schema.json`; the conformance test compares it with the loader.
5. If generator output changed, regenerate `examples/anchor/admin` (the command is in [cli.md](cli.md)).

A change that makes an existing valid manifest or policy invalid, or changes what a loader returns for one, needs a new specification version in `spec/v2`, not an edit to `spec/v1`.

## Continuous integration

`.github/workflows/ci.yml` runs on Ubuntu, macOS and Windows:

- **rust**: format, clippy, tests, then the real source on each platform. On Linux it installs a root-owned `/etc/anchor/policy.json` and expects `managed`, then loosens its mode and expects `untrusted`. On Windows it imports the generated `.reg` file and expects `managed`, then adds an unknown value and expects `invalid`. On macOS it writes a plist into `/Library/Managed Preferences` and expects `managed`.
- **node**: builds the addon, type-checks, tests and runs the example.
- **prebuilds**: builds the addon for all six targets and uploads each `.node` file as an artifact.

The workflow has not run yet. The Windows and macOS steps in particular are unverified, and the macOS step relies on a plist written directly into `/Library/Managed Preferences` being reported as forced, which is not how MDM delivers a profile.

## Packaging and release

Nothing has been published. The names are reserved by intent only: `rulepin` on npm, `rulepin` and `rulepin-cli` on crates.io, source at `ridgeline-global/rulepin`, MIT.

### npm

The package is set up for napi-rs prebuilt binaries: one main package, `rulepin`, plus one package per platform (`rulepin-darwin-arm64`, `rulepin-win32-x64-msvc` and so on) that holds only the `.node` file. `binding.cjs` loads a `.node` file beside it if there is one, and otherwise requires the platform package. The targets are listed under `napi.targets` in `packages/node/package.json`.

To release, in `packages/node`:

1. Download the `prebuilds` artifacts from CI and put all six `.node` files in `artifacts/`.
2. `pnpm exec napi create-npm-dirs` creates the `npm/<platform>/` package directories.
3. `pnpm exec napi artifacts --output-dir artifacts` moves each `.node` file into its directory. It refuses to continue if any target's file is missing.
4. `pnpm exec napi pre-publish -t npm` adds the platform packages to `optionalDependencies` and publishes them.
5. `pnpm publish` publishes the main package.

What has been verified locally:

- `pnpm build && pnpm pack` produces a tarball containing the addon for the build machine, and that tarball installs and runs in a separate project (macOS arm64).
- `pnpm --filter rulepin build:native --target x86_64-apple-darwin` cross-builds an x64 addon on an arm64 Mac, which is the command the `prebuilds` job runs.
- Step 2 creates the six package directories, and step 3 stops with a clear error when only some targets are present.

Steps 4 and 5 have not been run, and no addon has been built for Windows.

The package has no README of its own; copy the repository's into `packages/node` before publishing.

### crates.io

Publish `rulepin` first, then `rulepin-cli`, which depends on it by version. `packages/node` is marked `publish = false`.

### Versions

The crates and the npm package share one version, set in the root `Cargo.toml` and in `packages/node/package.json`. The specification version (`"rulepin": 1`) is separate and changes only when the format does.
