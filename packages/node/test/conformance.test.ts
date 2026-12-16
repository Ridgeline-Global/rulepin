/** Runs the shared fixtures in `spec/v1/conformance` through the binding. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { evaluatePolicy, ManifestError, PolicyError, type ManifestLike, type PolicyInput } from "../lib/index.ts";

const fixtures = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../../spec/v1/conformance/${name}`, import.meta.url), "utf8"));

test("policy cases", () => {
  const { manifest, cases } = fixtures("policy-cases.json") as {
    manifest: ManifestLike;
    cases: { name: string; input: PolicyInput; expect: unknown }[];
  };
  assert.ok(cases.length > 80);
  for (const { name, input, expect } of cases) {
    let actual: unknown;
    try {
      const policy = evaluatePolicy(manifest, input);
      const { policies } = policy.toJSON();
      assert.equal(policy.managed, Object.keys(policies).length > 0, name);
      actual = { policies };
    } catch (error) {
      assert.ok(error instanceof PolicyError, `${name}: ${String(error)}`);
      assert.ok(error.message.length > 0 && error.origin !== undefined, name);
      actual = { error: error.code };
    }
    assert.deepEqual(actual, expect, name);
  }
});

test("manifest cases", () => {
  const { cases } = fixtures("manifest-cases.json") as {
    cases: { name: string; manifest: ManifestLike; valid: boolean }[];
  };
  for (const { name, manifest, valid } of cases) {
    const check = () => evaluatePolicy(manifest, { kind: "preferences", forced: {} });
    if (valid) assert.equal(check().managed, false, name);
    else assert.throws(check, ManifestError, name);
  }
});
