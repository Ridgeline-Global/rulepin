import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { evaluatePolicy, generateDocs, type Manifest, ManifestError, readPolicy } from "rulepin";

const spec = JSON.parse(
  readFileSync(new URL("../../../spec/cases.json", import.meta.url), "utf8"),
) as {
  manifest: Manifest;
  cases: { name: string; platform: NodeJS.Platform; snapshot: object; expect: object }[];
};

test("every case crosses the native boundary unchanged", () => {
  for (const { name, platform, snapshot, expect } of spec.cases) {
    const { sources, ...rest } = evaluatePolicy(spec.manifest, platform, snapshot);
    const plain = sources.map((source) => {
      const { detail: _, ...kept } = source as { detail?: string };
      return kept;
    });
    assert.equal(JSON.stringify({ sources: plain, ...rest }), JSON.stringify(expect), name);
  }
});

test("a machine without a policy has no sources", () => {
  const nowhere: Manifest = {
    ...spec.manifest,
    locations: {
      macos: { profile: "/nowhere/rulepin.plist", file: "/nowhere/policy.json" },
      windows: { key: "SOFTWARE\\Policies\\Rulepin\\Nowhere", file: "C:\\nowhere\\policy.json" },
      linux: { file: "/nowhere/policy.json" },
    },
  };
  assert.deepEqual(readPolicy(nowhere), { sources: [] });
});

test("a bad manifest or snapshot throws", () => {
  assert.throws(() => readPolicy({ ...spec.manifest, rulepin: 1 } as never), ManifestError);
  assert.throws(() => generateDocs(spec.manifest), ManifestError);
  assert.throws(() => evaluatePolicy(spec.manifest, "linux", { nope: 1 } as never), TypeError);
});
