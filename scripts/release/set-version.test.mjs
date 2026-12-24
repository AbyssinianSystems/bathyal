// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict";
import { test } from "node:test";
import { updateChangelog } from "./set-version.mjs";

const log = "# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-12-21\n\nFirst.\n";

test("adds the generated notes under a new version", () => {
  const out = updateChangelog(log, "0.2.0", "2027-01-02", "## 0.2.0 (2027-01-02)\n\n### Features\n\n* a\n");
  assert.equal(out, "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2027-01-02\n\n### Features\n\n* a\n\n## [0.1.0] - 2026-12-21\n\nFirst.\n");
});

test("keeps what was written by hand", () => {
  const written = log.replace("## [Unreleased]\n", "## [Unreleased]\n\nBack up first.\n");
  const out = updateChangelog(written, "0.2.0", "2027-01-02", "## 0.2.0\n\n* a");
  assert.match(out, /## \[Unreleased\]\n\n## \[0\.2\.0\] - 2027-01-02\n\nBack up first\.\n\n\* a\n/);
});
