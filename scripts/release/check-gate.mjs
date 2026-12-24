// SPDX-License-Identifier: GPL-3.0-or-later
//
// Stops a release early if its `approve` job would not wait for anyone.
//
//   node scripts/release/check-gate.mjs
import { execFileSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** Why the `approve` job would not stop for anyone. `env` is undefined when there is no such environment. */
export function gateProblems(env) {
  const rule = env?.protection_rules?.find((r) => r.type === "required_reviewers");
  if (rule?.reviewers?.length) return [];
  return ["The GitHub environment `release` has no required reviewer, so nothing would wait for approval. Set it up as docs/releasing.md says."];
}

function main() {
  // The list, because asking for a missing environment by name is an error.
  const path = `repos/${process.env.GITHUB_REPOSITORY}/environments?per_page=100`;
  const { environments } = JSON.parse(execFileSync("gh", ["api", path], { encoding: "utf8" }));
  const found = gateProblems(environments.find((e) => e.name === "release"));
  for (const problem of found) console.log(`::error::${problem}`);
  if (found.length) process.exit(1);
  console.log("ok");
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) main();
