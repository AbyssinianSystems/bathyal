// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict";
import { test } from "node:test";
import { review } from "./review.mjs";

const commit = (subject) => ({ sha: "0123456789abcdef", subject });
const author = (number) => ({ 1: "Rihoj", 2: "someone" })[number];

test("other people's work and commits without a pull request are named", () => {
  const text = review([commit("feat: a (#1)"), commit("fix: b (#2)"), commit("fix: c"), commit("chore(release): 0.5.0")], [], author);
  assert.match(text, /- fix: b \(#2\) \(by someone\)/);
  assert.match(text, /- fix: c \(no pull request, 0123456789ab\)/);
  assert.doesNotMatch(text, /feat: a|chore\(release\)/);
  assert.match(text, /Nothing changed in how releases are built/);
});

test("changed build files are listed", () => {
  const text = review([commit("feat: a (#1)")], [".github/workflows/release.yml"], author);
  assert.match(text, /Every change is from a pull request Rihoj's account opened/);
  assert.match(text, /- `\.github\/workflows\/release\.yml`/);
});
