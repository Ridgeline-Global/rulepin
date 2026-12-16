/**
 * Prints the managed policy this machine gives Anchor, and how each setting
 * resolves against a user's saved choice.
 *
 *   node print-policy.ts
 *   node print-policy.ts --demo-file policy.json
 *
 * `--demo-file` reads a policy file you own instead of the system locations.
 * It is for trying Rulepin out and has no place in a shipped app.
 */
import { resolve } from "node:path";
import { realpathSync } from "node:fs";

import { loadPolicy, PolicyError, type LoadOptions } from "rulepin";

import manifest from "./rulepin.json" with { type: "json" };

const flag = process.argv.indexOf("--demo-file");
let options: LoadOptions = {};
if (flag !== -1) {
  const file = process.argv[flag + 1];
  if (!file) {
    console.error("--demo-file needs a path");
    process.exit(64);
  }
  options = { file: realpathSync(resolve(file)), devTrustCurrentUser: true };
}

// What this user saved in the app's own settings.
const saved = { defaultRuntimeMode: "full-access", enableAgentBrowserAccess: true };

try {
  const policy = loadPolicy(manifest, options);
  const origin = policy.origin;
  console.log(
    origin === undefined
      ? "status: unmanaged"
      : `status: managed by ${origin.kind} ${"path" in origin ? origin.path : "key" in origin ? origin.key : origin.domain}`,
  );
  if (policy.managed) console.log(`organization: ${policy.get("organization") ?? "(not named)"}`);

  for (const name of ["defaultRuntimeMode", "enableAgentBrowserAccess"] as const) {
    const effective = policy.resolve(name, saved[name]);
    console.log(`${name}: ${JSON.stringify(effective)} (policy: ${policy.source(name)}, saved: ${JSON.stringify(saved[name])})`);
  }
} catch (error) {
  if (!(error instanceof PolicyError)) throw error;
  // A real app stops here, or starts in its most restricted mode.
  console.log(`status: error (${error.code})`);
  console.log(error.message);
  process.exitCode = 1;
}
