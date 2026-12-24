// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict";
import { test } from "node:test";
import { ciProblems } from "./check-ci.mjs";

const run = (change) => ({
  name: "linux", app: { slug: "github-actions" }, status: "completed", conclusion: "success", started_at: "2027-01-02T00:00:00Z", html_url: "u", ...change,
});

test("a release needs CI to have passed on its commit", () => {
  assert.deepEqual(ciProblems([run()]), []);
  assert.match(ciProblems([])[0], /has not run/);
  assert.match(ciProblems([run({ name: "naming" }), run({ app: { slug: "other" } })])[0], /has not run/);
  assert.match(ciProblems([run({ status: "in_progress", conclusion: null })])[0], /still running/);
  assert.match(ciProblems([run({ conclusion: "failure" })])[0], /did not pass on this commit \(failure\)/);
});

test("the newest run counts", () => {
  const later = { started_at: "2027-01-02T01:00:00Z" };
  assert.deepEqual(ciProblems([run({ conclusion: "failure" }), run(later)]), []);
  assert.match(ciProblems([run(), run({ ...later, conclusion: "failure" })])[0], /failure/);
});
