// SPDX-License-Identifier: GPL-3.0-or-later
//
// What the release workflows must keep doing, whatever else changes in them.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { gateProblems } from "./check-gate.mjs";

const folder = new URL("../../.github/workflows/", import.meta.url);
const read = (name) => readFileSync(new URL(name, folder), "utf8");
/** The jobs of a workflow as text, by name. */
const jobs = (name) => {
  const parts = read(name).split(/^jobs:$/m)[1].split(/^  ([\w-]+):$/m);
  return Object.fromEntries(parts.slice(1).flatMap((part, i, all) => (i % 2 ? [] : [[part, all[i + 1]]])));
};
const needs = (job) => (job.match(/^    needs: \[?([^\]\n]*)\]?$/m)?.[1] ?? "").split(", ").filter(Boolean);

test("publishing needs an environment that someone has to approve", () => {
  const rule = { type: "required_reviewers", reviewers: [{ type: "User", reviewer: { login: "owner" } }] };
  assert.deepEqual(gateProblems({ protection_rules: [{ type: "branch_policy" }, rule] }), []);
  for (const env of [undefined, {}, { protection_rules: [{ type: "branch_policy" }] }, { protection_rules: [{ ...rule, reviewers: [] }] }]) {
    assert.match(gateProblems(env)[0], /no required reviewer/);
  }
});

test("nothing is tagged or published without the approval", () => {
  const all = jobs("release.yml");
  assert.match(all.approve, /^    environment: release$/m);
  assert.deepEqual(needs(all.approve), ["build"]);
  assert.ok(needs(all.publish).includes("approve"));
  // A status function in `if` would run the job without the approval.
  for (const name of ["build", "approve", "publish"]) assert.doesNotMatch(all[name], /^    if:.*(always|cancelled|failure)\(/m, name);
  // The app's token, which is what can tag, exists only after it.
  for (const [name, job] of Object.entries(all)) if (name !== "publish") assert.doesNotMatch(job, /create-github-app-token/, name);
});

test("a dry run changes nothing", () => {
  const steps = jobs("release.yml").publish.split(/^      - /m).slice(1);
  const changing = steps.filter((step) => /git\/refs|gh release/.test(step));
  assert.equal(changing.length, 2);
  for (const step of changing) assert.match(step, /^        if: inputs\.mode == 'release'$/m);
});

test("only the owner can start a release or re-run its last step", () => {
  const all = jobs("release.yml");
  const first = (job) => job.split(/^      - /m)[1];
  assert.match(first(all.cut), /triggering_actor[^]*== Rihoj/);
  assert.match(first(all.publish), /triggering_actor[^]*== Rihoj/);
});

test("the version commit is tested as it ships", () => {
  const { build } = jobs("release.yml");
  assert.match(build, /ref: \$\{\{ needs\.cut\.outputs\.sha \}\}/);
  assert.match(build, /run: cargo test /);
  assert.match(build, /run: scripts\/check-archive\.sh /);
  assert.doesNotMatch(build, /continue-on-error|^        if:/m);
});

test("the tested commit is kept until it is published, so that failed jobs can be re-run", () => {
  const { cleanup } = jobs("release.yml");
  assert.deepEqual(needs(cleanup), ["publish"]);
  assert.doesNotMatch(cleanup, /^    if:/m);
});

test("no workflow runs with this repository's secrets on behalf of a pull request", () => {
  for (const name of readdirSync(folder)) assert.doesNotMatch(read(name), /^\s*(-\s*)?["']?pull_request_target\b/m, name);
});

test("merging up ignores forks and never runs a branch's code", () => {
  const text = read("merge-up.yml");
  assert.match(text, /workflow_run\.head_repository\.full_name == github\.repository/);
  // A name from the event is text a contributor can choose.
  assert.doesNotMatch(text.split(/^    steps:$/m)[1], /github\.event\./);
  assert.match(text, /git checkout -q --detach "\$GITHUB_SHA"/);
});

test("merging up starts after the workflows it waits for", () => {
  const names = read("merge-up.yml").match(/^    workflows: \[(.*)\]$/m)[1].split(", ");
  assert.deepEqual(names, ["ci.yml", "release.yml"].map((name) => read(name).match(/^name: (.*)$/m)[1]));
});

test("the release app's token can tag and merge commits that change workflow files", () => {
  for (const name of ["release.yml", "merge-up.yml"]) assert.match(read(name), /^          permission-workflows: write$/m, name);
});
