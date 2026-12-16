import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

import { evaluatePolicy, loadPolicy, ManifestError, PolicyError, type Manifest } from "../lib/index.ts";
import anchor from "../../../examples/anchor/rulepin.json" with { type: "json" };

const manifest = {
  rulepin: 1,
  application: { id: "com.example.rulepin-test", name: "Rulepin Test", vendor: "Example" },
  policies: {
    telemetry: { type: "boolean" },
    mode: { type: "enum", values: ["open", "approval-required"] },
    retries: { type: "integer", minimum: 0, maximum: 5 },
    homepage: { type: "string" },
    allowedHosts: { type: "list" },
  },
} as const satisfies Manifest;

const root = realpathSync(mkdtempSync(join(tmpdir(), "rulepin-")));
after(() => rmSync(root, { recursive: true, force: true }));

function policyFile(name: string, document: unknown): string {
  const file = join(root, name);
  writeFileSync(file, JSON.stringify(document), { mode: 0o644 });
  chmodSync(file, 0o644);
  return file;
}

const posix = process.platform !== "win32";
const isRoot = posix && process.getuid?.() === 0;

test("a policy file yields typed values, locks and sources", () => {
  const file = policyFile("managed.json", {
    rulepin: 1,
    locked: { telemetry: false, allowedHosts: ["a.example"] },
    defaults: { mode: "approval-required", retries: 3 },
  });
  const policy = loadPolicy(manifest, { file, devTrustCurrentUser: true });

  assert.equal(policy.managed, true);
  assert.deepEqual(policy.origin, { kind: "file", path: file });

  const telemetry: boolean | undefined = policy.get("telemetry");
  const mode: "open" | "approval-required" | undefined = policy.get("mode");
  const retries: number | undefined = policy.get("retries");
  const hosts: readonly string[] | undefined = policy.get("allowedHosts");
  assert.deepEqual([telemetry, mode, retries, hosts], [false, "approval-required", 3, ["a.example"]]);
  assert.equal(policy.get("homepage"), undefined);

  assert.equal(policy.isLocked("telemetry"), true);
  assert.equal(policy.isLocked("mode"), false);
  assert.equal(policy.isLocked("homepage"), false);
  assert.deepEqual(
    [policy.source("telemetry"), policy.source("mode"), policy.source("homepage")],
    ["locked", "default", "unset"],
  );

  // A lock beats the user's choice even when its value is false.
  assert.equal(policy.resolve("telemetry", true), false);
  // A default yields to the user's choice and applies when there is none.
  assert.equal(policy.resolve("mode", "open"), "open");
  assert.equal(policy.resolve("mode", undefined), "approval-required");
  // An unset policy leaves the user's choice, then the fallback.
  assert.equal(policy.resolve("homepage", "https://user.example"), "https://user.example");
  assert.equal(policy.resolve("homepage", undefined), undefined);
  assert.equal(policy.resolve("homepage", undefined, "about:blank"), "about:blank");

  assert.deepEqual(policy.toJSON().policies["retries"], { value: 3, source: "default" });
});

test("the result is immutable and rejects names the manifest lacks", () => {
  const file = policyFile("frozen.json", { rulepin: 1, locked: { allowedHosts: ["a.example"] } });
  const policy = loadPolicy(manifest, { file, devTrustCurrentUser: true });
  assert.ok(Object.isFrozen(policy));
  assert.throws(() => {
    (policy as { managed: boolean }).managed = false;
  }, TypeError);
  assert.throws(() => (policy.get("allowedHosts") as string[]).push("evil.example"), TypeError);
  // @ts-expect-error: not a policy in the manifest
  assert.throws(() => policy.get("telemetri"), RangeError);
  // @ts-expect-error: not a policy in the manifest
  assert.throws(() => policy.isLocked("nope"), RangeError);
  // @ts-expect-error: the user's value must have the policy's type
  policy.resolve("telemetry", "yes");
});

test("a missing file is an unmanaged machine", () => {
  const policy = loadPolicy(manifest, { file: join(root, "missing.json") });
  assert.equal(policy.managed, false);
  assert.equal(policy.origin, undefined);
  assert.equal(policy.source("telemetry"), "unset");
  assert.equal(policy.resolve("telemetry", true), true);
});

test("the platform's own source reports this made-up application as unmanaged", () => {
  assert.equal(loadPolicy(manifest).managed, false);
});

test("an untrusted, invalid or conflicting file throws a PolicyError", () => {
  const good = { rulepin: 1, locked: { telemetry: false } };
  const expectError = (file: string, code: string, options = { devTrustCurrentUser: true }) =>
    assert.throws(
      () => loadPolicy(manifest, { file, ...options }),
      (error) => {
        assert.ok(error instanceof PolicyError);
        assert.equal(error.code, code, error.message);
        assert.deepEqual(error.origin, { kind: "file", path: file });
        assert.ok(error.message.includes(file));
        return true;
      },
    );

  expectError(policyFile("typo.json", { rulepin: 1, locked: { telemetri: false } }), "invalid");
  expectError(policyFile("type.json", { rulepin: 1, locked: { telemetry: "no" } }), "invalid");
  expectError(policyFile("both.json", { rulepin: 1, locked: { mode: "open" }, defaults: { mode: "open" } }), "conflict");

  if (posix) {
    if (!isRoot) expectError(policyFile("mine.json", good), "untrusted", { devTrustCurrentUser: false });
    const loose = policyFile("loose.json", good);
    chmodSync(loose, 0o666);
    expectError(loose, "untrusted");
  } else {
    expectError(policyFile("windows.json", good), "unsupported", { devTrustCurrentUser: false });
  }
});

test("an invalid manifest throws a ManifestError", () => {
  assert.throws(
    () => loadPolicy({ ...manifest, policies: { Defaults: { type: "boolean" } } }),
    (error) => error instanceof ManifestError && /reserved/.test(error.message),
  );
});

test("evaluatePolicy applies a Windows key or macOS preferences given as data", () => {
  const windows = evaluatePolicy(manifest, {
    kind: "registry",
    key: {
      values: { Telemetry: { type: "REG_DWORD", data: 0 } },
      subkeys: { Defaults: { values: { mode: { type: "REG_SZ", data: "open" } } } },
    },
  });
  assert.equal(windows.get("telemetry"), false);
  assert.equal(windows.source("mode"), "default");
  assert.deepEqual(windows.origin, { kind: "windows-registry", key: "SOFTWARE\\Policies\\Example\\Rulepin Test" });

  const macos = evaluatePolicy(manifest, { kind: "preferences", forced: { retries: 2, Defaults: { telemetry: true } } });
  assert.equal(macos.isLocked("retries"), true);
  assert.equal(macos.source("telemetry"), "default");
});

test("a manifest imported from JSON keeps its policy names", () => {
  const policy = evaluatePolicy(anchor, {
    kind: "document",
    text: JSON.stringify({ rulepin: 1, locked: { enableAgentBrowserAccess: false } }),
  });
  assert.equal(policy.isLocked("enableAgentBrowserAccess"), true);
  assert.equal(policy.resolve("enableAgentBrowserAccess", true), false);
  // @ts-expect-error: not a policy in Anchor's manifest
  assert.throws(() => policy.get("enableEverything"), RangeError);
});
