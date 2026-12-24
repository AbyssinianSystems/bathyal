// SPDX-License-Identifier: GPL-3.0-or-later
//
// Stops a release when CI has not passed on the commit it starts from. The
// release builds and tests that commit again, but leaves clippy, the license
// checks and the advisories to CI.
//
//   node scripts/release/check-ci.mjs <commit> release|dry-run
import { execFileSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** The job in ci.yml. */
const CHECK = "linux";

/** Why `runs`, the check runs of a commit, do not show that CI passed. */
export function ciProblems(runs) {
  const [last] = runs
    .filter((run) => run.name === CHECK && run.app?.slug === "github-actions")
    .sort((a, b) => b.started_at.localeCompare(a.started_at));
  if (!last) return [`CI has not run on this commit: there is no \`${CHECK}\` check.`];
  if (last.status !== "completed") return [`CI is still running on this commit: ${last.html_url}`];
  if (last.conclusion !== "success") return [`CI did not pass on this commit (${last.conclusion}): ${last.html_url}`];
  return [];
}

function main([commit, mode]) {
  const path = `repos/${process.env.GITHUB_REPOSITORY}/commits/${commit}/check-runs?check_name=${CHECK}&per_page=100`;
  const found = ciProblems(JSON.parse(execFileSync("gh", ["api", path], { encoding: "utf8" })).check_runs);
  for (const problem of found) console.log(`::${mode === "release" ? "error" : "warning"}::${problem}`);
  if (!found.length) console.log("ok");
  else if (mode === "release") process.exit(1);
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
