/**
 * Rulepin reads the policy an organization set for a desktop application:
 * macOS forced preferences, Windows Group Policy, or a root-owned JSON file on
 * Linux. The reading and checking is done by the Rust core; this file gives
 * it types.
 */
import { createRequire } from "node:module";

const native = createRequire(import.meta.url)("../binding.cjs") as typeof import("../binding.cjs");

/** One policy an administrator may set. */
export type PolicyDefinition = { readonly title?: string; readonly description?: string } & (
  | { readonly type: "boolean" | "string" | "list" }
  | { readonly type: "integer"; readonly minimum?: number; readonly maximum?: number }
  | { readonly type: "enum"; readonly values: readonly string[] }
);

/** The manifest format, version 1. See `spec/v1/manifest.schema.json`. */
export interface Manifest {
  readonly $schema?: string;
  readonly rulepin: 1;
  readonly application: {
    /** Reverse-DNS identifier. On macOS, the bundle identifier. */
    readonly id: string;
    readonly name: string;
    readonly vendor: string;
  };
  readonly policies: Readonly<Record<string, PolicyDefinition>>;
  readonly platforms?: {
    readonly macos?: { readonly domain?: string; readonly file?: string };
    readonly windows?: { readonly key?: string };
    readonly linux?: { readonly file?: string };
  };
}

/**
 * What the functions here accept as a manifest: a {@link Manifest} written in
 * TypeScript, or one imported from a JSON file, whose `type` fields TypeScript
 * widens to `string`. The core validates it either way.
 */
export interface ManifestLike {
  readonly policies: Readonly<Record<string, { readonly type: string }>>;
}

/** Any policy value. */
export type PolicyValue = boolean | number | string | readonly string[];

/** The names of a manifest's policies. */
export type PolicyName<M extends ManifestLike> = keyof M["policies"] & string;

/** The value type of one policy, from its definition. */
export type ValueOf<D> = D extends { readonly type: infer T }
  ? string extends T
    ? PolicyValue
    : T extends "boolean"
      ? boolean
      : T extends "integer"
        ? number
        : T extends "list"
          ? readonly string[]
          : T extends "enum"
            ? D extends { readonly values: readonly (infer V)[] }
              ? V
              : string
            : T extends "string"
              ? string
              : PolicyValue
  : PolicyValue;

/**
 * How the organization set a policy: `locked` means it requires the value,
 * `default` means it suggests one, `unset` means it said nothing.
 */
export type PolicySource = "locked" | "default" | "unset";

/** Where a policy was read from. */
export type PolicyOrigin =
  | { readonly kind: "macos-managed-preferences"; readonly domain: string }
  | { readonly kind: "windows-registry"; readonly key: string }
  | { readonly kind: "file"; readonly path: string };

export type PolicyErrorCode = "unsupported" | "unreadable" | "untrusted" | "invalid" | "conflict";

/**
 * The application cannot tell whether it is managed. Stop, or run with the
 * most restrictive settings; do not carry on as if unmanaged.
 */
export class PolicyError extends Error {
  readonly code: PolicyErrorCode;
  readonly origin: PolicyOrigin | undefined;

  constructor(code: PolicyErrorCode, message: string, origin?: PolicyOrigin) {
    super(message);
    this.name = "PolicyError";
    this.code = code;
    this.origin = origin;
  }
}

/** The manifest is not valid. This is a bug in the application, not on the machine. */
export class ManifestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ManifestError";
  }
}

interface Setting {
  readonly value: PolicyValue;
  readonly source: "locked" | "default";
}

interface NativePolicy {
  readonly managed: boolean;
  readonly origin?: PolicyOrigin;
  readonly policies: Readonly<Record<string, Setting>>;
}

/** The organization's policy for the application, read once. Immutable. */
export class Policy<M extends ManifestLike = Manifest> {
  /** Whether the organization set at least one policy. */
  readonly managed: boolean;
  /** Where the policy was read from, when the machine is managed. */
  readonly origin: PolicyOrigin | undefined;
  readonly #names: ReadonlySet<string>;
  readonly #settings: ReadonlyMap<string, Setting>;

  /** @internal Use {@link loadPolicy}. */
  constructor(manifest: M, result: NativePolicy) {
    this.managed = result.managed;
    this.origin = result.origin && Object.freeze(result.origin);
    this.#names = new Set(Object.keys(manifest.policies));
    this.#settings = new Map(
      Object.entries(result.policies).map(([name, setting]) => [
        name,
        { source: setting.source, value: Array.isArray(setting.value) ? Object.freeze(setting.value) : setting.value },
      ]),
    );
    Object.freeze(this);
  }

  #setting(name: string): Setting | undefined {
    if (!this.#names.has(name)) {
      // A misspelled name must not read as "the organization said nothing".
      throw new RangeError(`"${name}" is not a policy in the manifest`);
    }
    return this.#settings.get(name);
  }

  /** The organization's value, whether locked or a default; `undefined` when unset. */
  get<K extends PolicyName<M>>(name: K): ValueOf<M["policies"][K]> | undefined {
    return this.#setting(name)?.value as ValueOf<M["policies"][K]> | undefined;
  }

  /** Whether the organization requires its value. Refuse the user's changes when true. */
  isLocked(name: PolicyName<M>): boolean {
    return this.#setting(name)?.source === "locked";
  }

  source(name: PolicyName<M>): PolicySource {
    return this.#setting(name)?.source ?? "unset";
  }

  /**
   * The value the application should use: the locked value if there is one,
   * else the user's own choice, else the organization's default, else
   * `fallback`.
   */
  resolve<K extends PolicyName<M>, V extends ValueOf<M["policies"][K]>>(
    name: K,
    userValue: V | undefined,
    fallback: V,
  ): V;
  resolve<K extends PolicyName<M>, V extends ValueOf<M["policies"][K]>>(
    name: K,
    userValue: V | undefined,
  ): V | undefined;
  resolve(name: PolicyName<M>, userValue: unknown, fallback?: unknown): unknown {
    const setting = this.#setting(name);
    if (setting?.source === "locked") return setting.value;
    return userValue ?? setting?.value ?? fallback;
  }

  /** Every policy the organization set. */
  toJSON(): NativePolicy {
    return {
      managed: this.managed,
      ...(this.origin ? { origin: this.origin } : {}),
      policies: Object.fromEntries(this.#settings),
    };
  }
}

export interface LoadOptions {
  /** Read this JSON policy file instead of the platform's source. */
  readonly file?: string;
  /**
   * Also accept a policy file the current user owns. For tests and demos
   * only: with this set, a user can write their own policy.
   */
  readonly devTrustCurrentUser?: boolean;
}

function unwrap<M extends ManifestLike>(manifest: M, answer: string): Policy<M> {
  const result = JSON.parse(answer) as {
    policy?: NativePolicy;
    error?: { code: PolicyErrorCode; message: string; origin?: PolicyOrigin };
    manifestError?: string;
    inputError?: string;
  };
  if (result.policy) return new Policy(manifest, result.policy);
  if (result.error) throw new PolicyError(result.error.code, result.error.message, result.error.origin);
  if (result.manifestError) throw new ManifestError(result.manifestError);
  throw new TypeError(result.inputError ?? "unexpected answer from the native module");
}

/**
 * Reads this machine's policy for the application, synchronously. Call it
 * once at startup, before settings are read, and keep the result.
 *
 * @throws {PolicyError} when a source is unreadable, untrusted, invalid or in
 *   conflict. Treat that as fatal, never as an unmanaged machine.
 * @throws {ManifestError} when the manifest is not valid.
 */
export function loadPolicy<const M extends ManifestLike>(manifest: M, options: LoadOptions = {}): Policy<M> {
  return unwrap(manifest, native.load(JSON.stringify(manifest), options.file, options.devTrustCurrentUser));
}

/** The contents of a policy source, given as data. The conformance fixtures use this form. */
export type PolicyInput =
  | { readonly kind: "document"; readonly text: string }
  | { readonly kind: "registry"; readonly key: RegistryKey | null }
  | { readonly kind: "preferences"; readonly forced: Readonly<Record<string, unknown>> };

export interface RegistryKey {
  readonly values?: Readonly<Record<string, { readonly type: string; readonly data?: unknown }>>;
  readonly subkeys?: Readonly<Record<string, RegistryKey>>;
}

/**
 * Applies the manifest to a source's contents without touching the machine.
 * Use it to test how the application behaves under a given policy.
 *
 * @throws {PolicyError} as {@link loadPolicy} does.
 */
export function evaluatePolicy<const M extends ManifestLike>(manifest: M, input: PolicyInput): Policy<M> {
  return unwrap(manifest, native.evaluate(JSON.stringify(manifest), JSON.stringify(input)));
}
