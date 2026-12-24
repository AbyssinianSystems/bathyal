// SPDX-License-Identifier: GPL-3.0-or-later
//
// The release notes, as a semantic-release plugin. cut.mjs loads it.
import { execFileSync } from "node:child_process";
import { generateNotes as writeNotes } from "@semantic-release/release-notes-generator";
import { ownCommits } from "./cut-steps.mjs";

export async function generateNotes(config, context) {
  const { cwd, env, lastRelease, commits } = context;
  const git = (...args) => execFileSync("git", args, { cwd, env, encoding: "utf8" }).trim();
  const own = ownCommits(git, lastRelease?.gitHead);
  // A breaking change is listed wherever it sits: the notes must say when one does.
  const breaking = /^\w+(\([^)]*\))?!:|^BREAKING[ -]CHANGE:/m;
  const listed = commits.filter((c) => own.has(c.hash) || breaking.test(c.message));
  return writeNotes({ preset: "conventionalcommits", ...config }, { ...context, commits: listed });
}
