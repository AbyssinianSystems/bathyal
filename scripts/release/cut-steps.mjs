// SPDX-License-Identifier: GPL-3.0-or-later
//
// The parts of cut.mjs that need only git, kept apart so their tests run
// without installing semantic-release.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { currentVersion, setVersion, updateChangelog } from "./set-version.mjs";

export const isAncestor = (git, a, b) => {
  try {
    git("merge-base", "--is-ancestor", a, b);
    return true;
  } catch {
    return false;
  }
};

/** The newest release tag, or undefined before the first one. */
export const lastTag = (git) => git("tag", "--list", "v*", "--sort=-v:refname").split("\n")[0] || undefined;

/**
 * Why `branch` (checked out at `root`) cannot be released now. An empty list
 * means it can.
 */
export function problems(git, root, branch) {
  const found = [];
  // What main has and the branch does not is for the next version, so it is
  // neither compared nor in the way.
  if (!/^release\/\d+\.\d+$/.test(branch)) {
    found.push(`Releases come from a release/<major.minor> branch, not ${branch}.`);
  }
  const tag = lastTag(git);
  if (tag) {
    // Without this, the same version would be computed again, and a fix that
    // shipped in the last release could be missing from this one.
    if (!isAncestor(git, tag, "HEAD")) {
      found.push(
        `${tag} is not in ${branch}. If this is the next version, merge the merge-up pull request first. If this is a patch, make ${branch} again from the tag.`,
      );
    } else if (`v${currentVersion(root)}` !== tag) {
      found.push(`${branch} is at ${currentVersion(root)} but the last tag is ${tag}. Only the release workflow changes the version.`);
    }
  }
  return found;
}

/** Why `version`, worked out from the commits, cannot be released from `branch`. */
export function versionProblems(branch, version) {
  const line = branch.match(/^release\/(\d+\.\d+)$/)?.[1];
  if (!line || version.startsWith(`${line}.`)) return [];
  return [`The commits make this ${version}, which does not belong to ${branch}. See "The version does not match the branch" in docs/releasing.md.`];
}

/**
 * Commits that get a line in the notes and in the review: what landed on the
 * branch itself, and every squash merged pull request, wherever a merge up
 * brought it from. Commits inside a merged branch get none.
 */
export function ownCommits(git, since) {
  const range = since ? `${since}..HEAD` : "HEAD";
  const lines = (...args) => git(...args).split("\n").filter(Boolean);
  const squashed = lines("log", "--no-merges", "--format=%H %s", range).filter((line) => /\(#\d+\)$/.test(line));
  return new Set([...lines("rev-list", "--first-parent", range), ...squashed.map((line) => line.split(" ")[0])]);
}

export function nextPatch(version) {
  const [major, minor, patch] = version.split(".").map(Number);
  return `${major}.${minor}.${patch + 1}`;
}

/** Commits the version and its changelog on top of HEAD and returns the new SHA. */
export function commitVersion(git, root, version, notes, date = new Date().toISOString().slice(0, 10)) {
  const files = setVersion(root, version);
  const path = join(root, "CHANGELOG.md");
  writeFileSync(path, updateChangelog(readFileSync(path, "utf8"), version, date, notes));
  git("add", "CHANGELOG.md", ...files);
  git("commit", "-q", "-m", `chore(release): ${version}`);
  return git("rev-parse", "HEAD");
}
