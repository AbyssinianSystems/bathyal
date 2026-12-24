// SPDX-License-Identifier: GPL-3.0-or-later
//
// Adds to the run's page what the owner should look at before approving: who
// else's work is in the release, and changes to the files that build it. Green
// checks do not cover these, because a pull request can change its own checks.
//
//   node scripts/release/review.mjs <checkout at the version commit>
import { execFileSync } from "node:child_process";
import { appendFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { lastTag, ownCommits } from "./cut-steps.mjs";

const OWNER = "Rihoj";
/** What decides how a release is built, tested and published. */
const BUILD_FILES = [".github", "scripts", "rust-toolchain.toml", ":(glob)**/Cargo.toml", ":(glob)**/.cargo/**", ":(glob)**/build.rs"];

/** `commits` are `{ sha, subject }`, `author` gives a pull request's login. */
export function review(commits, files, author) {
  const others = [];
  for (const { sha, subject } of commits) {
    if (/^chore\(release\): /.test(subject) || /^Merge pull request /.test(subject)) continue;
    const number = subject.match(/\(#(\d+)\)$/)?.[1];
    const login = number && author(number);
    if (login !== OWNER) others.push(`- ${subject} (${login ? `by ${login}` : `no pull request, ${sha.slice(0, 12)}`})`);
  }
  return [
    "## Look at these before approving",
    others.length ? `Not opened by ${OWNER}:\n\n${others.join("\n")}` : `Every change is from a pull request ${OWNER}'s account opened.`,
    files.length ? `Files that decide how releases are built:\n\n${files.map((file) => `- \`${file}\``).join("\n")}` : "Nothing changed in how releases are built.",
  ].join("\n\n");
}

function main([root]) {
  const run = (command, args) => execFileSync(command, args, { cwd: root, encoding: "utf8", maxBuffer: 64 << 20 }).trim();
  const git = (...args) => run("git", args);
  const lines = (text) => text.split("\n").filter(Boolean);
  const since = lastTag(git);
  const range = since ? `${since}..HEAD` : "HEAD";
  const own = ownCommits(git, since);
  const commits = lines(git("log", "--format=%H %s", range))
    .map((line) => ({ sha: line.slice(0, line.indexOf(" ")), subject: line.slice(line.indexOf(" ") + 1) }))
    .filter(({ sha }) => own.has(sha));
  const files = since ? lines(git("diff", "--name-only", since, "HEAD", "--", ...BUILD_FILES)) : [];
  const text = review(commits, files, (number) => run("gh", ["api", `repos/${process.env.GITHUB_REPOSITORY}/pulls/${number}`, "--jq", ".user.login"]));
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
