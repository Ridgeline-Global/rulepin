/**
 * Rulepin finds and reads the policy an administrator deployed for Anchor, and
 * generates the documentation administrators deploy it from. The Rust core
 * does the work; this file gives it types.
 */
import { createRequire } from "node:module";

const native = createRequire(import.meta.url)("../binding.cjs") as typeof import("../binding.cjs");

type Path = readonly string[];

/** Where the policy lives and how Group Policy values map onto it. */
export interface Manifest {
  readonly rulepin: 2;
  readonly application: {
    readonly name: string;
    /** The preference domain a configuration profile targets. */
    readonly id: string;
    /** The command line tool administrators check a policy with. */
    readonly command: string;
  };
  readonly locations: {
    /** `profile` is where macOS writes an installed profile's managed preferences. */
    readonly macos: { readonly profile: string; readonly file: string };
    /** `key` is relative to `HKEY_LOCAL_MACHINE`. */
    readonly windows: { readonly key: string; readonly file: string };
    readonly linux: { readonly file: string };
  };
  readonly groupPolicy: {
    /** Registry value name to its place in the document. */
    readonly values: Readonly<
      Record<string, { readonly type: "string" | "json" | "boolean"; readonly path: Path }>
    >;
    /** Subkeys of checkboxes: each value set to 1 is one entry of the list at `path`. */
    readonly lists: Readonly<
      Record<string, { readonly path: Path; readonly names: readonly string[] }>
    >;
    /** Policies whose own DWORD says whether the values under a path count. Every list is one. */
    readonly groups: Readonly<Record<string, Path>>;
  };
  /** Only `generateDocs` needs this. */
  readonly docs?: Docs;
}

export interface Docs {
  /** A complete policy document, used in the deployment guides. */
  readonly example: unknown;
  /** What administrators should know about managing settings. */
  readonly settingsNotes?: readonly string[];
  readonly groups: readonly DocsGroup[];
}

/** One page of the reference. */
export interface DocsGroup {
  /** The page's file name, without `.md`. */
  readonly id: string;
  readonly title: string;
  readonly description: string;
  readonly entries: readonly DocsEntry[];
}

export interface DocsEntry {
  /** A top-level key of the document, a path under `limits`, or a key of `settings`. */
  readonly scope: "document" | "limit" | "setting";
  readonly key: string;
  readonly title: string;
  readonly description: string;
  /** What the value must be, in words. */
  readonly type: string;
  readonly values?: readonly { readonly value: unknown; readonly description?: string }[];
  readonly default?: unknown;
  readonly example: unknown;
  /** Whether a setting's example is locked, which is the default. Some cannot be locked alone. */
  readonly exampleLocked?: boolean;
  readonly notes?: readonly string[];
  /** The name of the policy in the Group Policy editor. */
  readonly groupPolicy?: string;
  readonly fields?: readonly {
    readonly key: string;
    readonly type: string;
    readonly default?: unknown;
    readonly description: string;
  }[];
}

/** Why a source that exists cannot be used. Never carry on as if there were no policy. */
export interface Failure {
  readonly path: string;
  /** Completes "Anchor cannot use the managed policy at <path>: …". */
  readonly reason: string;
  /** The system's own words, for logs. */
  readonly detail?: string;
}

/** What one source holds: JSON text not parsed yet, or a document built from native values. */
export type Source =
  | { readonly source: string; readonly text: string }
  | { readonly source: string; readonly document: unknown }
  | Failure;

export interface Reading {
  /** Every source that holds a policy, in the order to decode them. Empty means no policy. */
  readonly sources: readonly Source[];
  /** Set when two sources hold a policy. Report it once both have decoded. */
  readonly conflict?: Failure;
}

export type RegistryValue =
  | { readonly name: string; readonly type: "REG_SZ"; readonly data: string }
  | { readonly name: string; readonly type: "REG_DWORD"; readonly data: number }
  | { readonly name: string; readonly type: "other" };

/** A machine given as data. `null` contents cannot be read. */
export interface Snapshot {
  readonly files?: Readonly<Record<string, string | null>>;
  readonly propertyLists?: Readonly<Record<string, unknown>>;
  /** Keys of `HKEY_LOCAL_MACHINE` by path. */
  readonly registry?: Readonly<
    Record<
      string,
      { readonly values: readonly RegistryValue[]; readonly subkeys?: readonly string[] }
    >
  >;
  /** Makes every registry read fail with this Win32 error. */
  readonly registryFailure?: { readonly code: number };
}

/** The manifest is not valid. This is a bug in the application, not on the machine. */
export class ManifestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ManifestError";
  }
}

interface Answer {
  readonly reading?: Reading;
  readonly files?: Readonly<Record<string, string>>;
  readonly manifestError?: string;
  readonly snapshotError?: string;
}

function parse(json: string): Answer {
  const answer = JSON.parse(json) as Answer;
  if (answer.manifestError !== undefined) throw new ManifestError(answer.manifestError);
  if (answer.snapshotError !== undefined) throw new TypeError(answer.snapshotError);
  return answer;
}

/** Reads the policy this machine holds, synchronously. It does not validate the document. */
export function readPolicy(manifest: Manifest): Reading {
  return parse(native.read(JSON.stringify(manifest))).reading!;
}

/** Reads the policy a machine given as data holds, for any platform on any platform. */
export function evaluatePolicy(
  manifest: Manifest,
  platform: NodeJS.Platform,
  snapshot: Snapshot,
): Reading {
  return parse(native.evaluate(JSON.stringify(manifest), platform, JSON.stringify(snapshot)))
    .reading!;
}

/** The administrator documentation: Markdown files by name. */
export function generateDocs(manifest: Manifest): Readonly<Record<string, string>> {
  return parse(native.docs(JSON.stringify(manifest))).files!;
}
