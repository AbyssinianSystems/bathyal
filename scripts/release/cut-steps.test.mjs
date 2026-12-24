// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { commitVersion, nextPatch, ownCommits, problems, versionProblems } from "./cut-steps.mjs";

/** One crate of ours, and one from a registry that has the same version. */
const LOCK = '[[package]]\nname = "nt"\nversion = "0.1.0"\n\n[[package]]\nname = "other"\nversion = "0.1.0"\nsource = "registry"\n';

/** A repository at 0.1.0, tagged, with `origin/main` at the tag. */
function repo(t) {
  const root = mkdtempSync(join(tmpdir(), "bathyal-cut-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  // A git hook runs this suite with GIT_DIR set to the real repository.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));
  const git = (...args) => execFileSync("git", args, { cwd: root, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  git("init", "-q", "-b", "main");
  git("config", "user.name", "t");
  git("config", "user.email", "t@example.com");
  git("config", "commit.gpgsign", "false");
  mkdirSync(join(root, "guest"));
  for (const dir of ["", "guest/"]) {
    writeFileSync(join(root, `${dir}Cargo.toml`), '[workspace.package]\nversion = "0.1.0"\n');
    writeFileSync(join(root, `${dir}Cargo.lock`), LOCK);
  }
  writeFileSync(join(root, "CHANGELOG.md"), "# Changelog\n\n## [Unreleased]\n");
  git("add", ".");
  git("commit", "-q", "-m", "chore(release): 0.1.0");
  git("tag", "v0.1.0");
  const commit = (message) => {
    git("commit", "-q", "--allow-empty", "-m", message);
    return git("rev-parse", "HEAD");
  };
  const mainIs = (ref) => git("update-ref", "refs/remotes/origin/main", ref);
  mainIs("HEAD");
  return { root, git, commit, mainIs };
}

test("a release branch can be released while main is ahead of it", (t) => {
  const { root, git, commit, mainIs } = repo(t);
  git("checkout", "-q", "-b", "release/0.2");
  commit("feat: a");
  git("checkout", "-q", "main");
  commit("feat: for the version after");
  mainIs("HEAD");
  git("checkout", "-q", "release/0.2");
  assert.deepEqual(problems(git, root, "release/0.2"), []);
});

test("only release branches are released", (t) => {
  const { root, git } = repo(t);
  for (const branch of ["main", "feat/x", "release/v0.2.0", "release/0.2-old"]) {
    assert.match(problems(git, root, branch).join(), /Releases come from a release\//, branch);
  }
});

test("a branch without the last release in it is refused", (t) => {
  const { root, git, commit } = repo(t);
  git("checkout", "-q", "-b", "patch");
  commit("fix: shipped as a patch");
  commitVersion(git, root, "0.1.1", "");
  git("tag", "v0.1.1");
  git("checkout", "-q", "-b", "release/0.2", "v0.1.0");
  commit("feat: a");
  const found = problems(git, root, "release/0.2");
  assert.equal(found.length, 1);
  assert.match(found[0], /v0\.1\.1 is not in release\/0\.2/);
  git("merge", "-q", "--no-ff", "-m", "chore: merge 0.1 into main (#3)", "v0.1.1");
  assert.deepEqual(problems(git, root, "release/0.2"), []);
});

test("a version changed by hand is refused", (t) => {
  const { root, git } = repo(t);
  commitVersion(git, root, "0.2.0", "");
  assert.match(problems(git, root, "release/0.2").join(), /is at 0\.2\.0 but the last tag is v0\.1\.0/);
});

test("the version has to belong to the branch", () => {
  assert.deepEqual(versionProblems("release/0.5", "0.5.0"), []);
  assert.deepEqual(versionProblems("release/0.5", "0.5.12"), []);
  // Only fixes on a branch for a new minor, and a feature on a patch branch.
  assert.match(versionProblems("release/0.5", "0.4.1")[0], /make this 0\.4\.1, which does not belong to release\/0\.5/);
  assert.match(versionProblems("release/0.4", "0.5.0")[0], /0\.5\.0/);
  assert.match(versionProblems("release/0.5", "0.50.0")[0], /0\.50\.0/);
  // A dry run on main has nothing to compare with.
  assert.deepEqual(versionProblems("main", "0.5.0"), []);
});

test("the version commit sits on the released commit and keeps its SHA through a merge commit", (t) => {
  const { root, git, commit } = repo(t);
  const parent = commit("feat: a");
  const sha = commitVersion(git, root, "0.2.0", "## 0.2.0\n\n* a", "2027-01-02");
  assert.equal(git("rev-parse", `${sha}^`), parent);
  assert.equal(git("status", "--porcelain"), "");
  assert.match(readFileSync(join(root, "CHANGELOG.md"), "utf8"), /## \[0\.2\.0\] - 2027-01-02\n\n\* a/);
  for (const dir of ["", "guest/"]) {
    assert.match(git("show", `${sha}:${dir}Cargo.toml`), /version = "0\.2\.0"/);
    assert.equal(git("show", `${sha}:${dir}Cargo.lock`), LOCK.replace("0.1.0", "0.2.0").trim());
  }
  git("checkout", "-q", "-b", "merged", "v0.1.0");
  git("merge", "-q", "--no-ff", "-m", "chore(release): 0.2.0 (#1)", sha);
  git("merge-base", "--is-ancestor", sha, "HEAD");
});

test("notes list pull requests, not the commits inside one", (t) => {
  const { git, commit } = repo(t);
  git("checkout", "-q", "-b", "release/0.2");
  const fix = commit("fix: on the release branch (#2)");
  git("checkout", "-q", "main");
  git("checkout", "-q", "-b", "pr");
  const inner = commit("feat: inner");
  git("checkout", "-q", "main");
  const squashed = commit("feat: a (#3)");
  git("merge", "-q", "--no-ff", "-m", "Merge pull request #4 from o/merge-up/0.2", "release/0.2");
  git("merge", "-q", "--no-ff", "-m", "Merge pull request #5 from o/pr", "pr");
  const own = ownCommits(git, "v0.1.0");
  // Not on main's first-parent line, because a merge up brought it.
  assert.ok(own.has(fix));
  assert.ok(own.has(squashed));
  assert.ok(!own.has(inner));
});

test("next patch", () => assert.equal(nextPatch("0.3.9"), "0.3.10"));
