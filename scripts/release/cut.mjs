// SPDX-License-Identifier: GPL-3.0-or-later
//
// First job of the release workflow: works out the next version of a
// branch and commits it. That commit is what gets built, tested and, last of
// all, tagged; nothing here makes a tag or touches a branch.
//
//   node scripts/release/cut.mjs <checkout> <branch> release|dry-run|version-only
//
// semantic-release runs in dry-run mode only, for the version and the notes:
// left to itself it tags before anything is built.
import { execFileSync } from "node:child_process";
import { appendFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import semanticRelease from "semantic-release";
import { commitVersion, lastTag, nextPatch, problems, versionProblems } from "./cut-steps.mjs";

const [root, branch, mode] = process.argv.slice(2);
const { env } = process;
const run = (command, args, extra) =>
  execFileSync(command, args, { cwd: root, env: { ...env, ...extra }, encoding: "utf8" }).trim();
const git = (...args) => run("git", args);
const output = (values) => {
  for (const [key, value] of Object.entries(values)) {
    console.log(`${key}=${value}`);
    if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `${key}=${value}\n`);
  }
};
const summary = (text) => {
  console.log(text);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `${text}\n`);
};

const stopFor = (found) => {
  for (const problem of found) console.log(`::${mode === "release" ? "error" : "warning"}::${problem}`);
  if (found.length && mode === "release") process.exit(1);
};
stopFor(problems(git, root, branch));

const result = await semanticRelease(
  {
    dryRun: true,
    branches: [branch],
    tagFormat: "v${version}",
    plugins: [
      [
        "@semantic-release/commit-analyzer",
        {
          preset: "conventionalcommits",
          // Before 1.0 a breaking change bumps the minor. Remove this rule to release 1.0.0.
          releaseRules: [{ breaking: true, release: "minor" }],
        },
      ],
      fileURLToPath(new URL("./notes.mjs", import.meta.url)),
    ],
  },
  // It reads the branch from the workflow's ref, which is always main.
  { cwd: root, env: { ...env, GITHUB_REF: `refs/heads/${branch}`, GITHUB_REF_NAME: branch } },
);

let version = result ? result.nextRelease.version : undefined;
let notes = result ? result.nextRelease.notes : "";
if (!version) {
  summary("Nothing to release: no `feat`, `fix`, `perf`, `revert` or breaking change since the last tag.");
  if (mode !== "dry-run") process.exit(mode === "release" ? 1 : 0);
  version = nextPatch((lastTag(git) ?? "v0.0.0").slice(1));
  notes = "";
  summary(`The dry run goes on as ${version}.`);
}
stopFor(versionProblems(branch, version));
const tag = `v${version}`;
summary(`## ${tag} from ${branch}\n\n${notes}\n`);
if (mode === "version-only") process.exit(0);

const sha = commitVersion(git, root, version, notes);

if (env.NOTES) writeFileSync(env.NOTES, `${notes}\n`);
// Not a branch: it starts no workflow, no branch rule covers it, and nothing
// can be merged into it by mistake. The last job deletes it.
git("push", "-q", "origin", `${sha}:refs/cut/${env.GITHUB_RUN_ID}`);
output({ sha, tag });
