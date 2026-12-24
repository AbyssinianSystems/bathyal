// SPDX-License-Identifier: GPL-3.0-or-later
// Writes a release's version and changelog section into the files that carry them.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// The host crates and the guest DLLs are two workspaces with one version.
const MANIFESTS = ["Cargo.toml", "guest/Cargo.toml"];
const LOCKS = ["Cargo.lock", "guest/Cargo.lock"];

export function currentVersion(root) {
  return readFileSync(join(root, "Cargo.toml"), "utf8").match(/^version = "([^"]+)"/m)[1];
}

/** Sets the version everywhere and returns the files it wrote. */
export function setVersion(root, next) {
  const old = currentVersion(root);
  const written = [];
  const edit = (file, change) => {
    const path = join(root, file);
    const before = readFileSync(path, "utf8");
    const after = change(before);
    if (after === before) throw new Error(`${file}: no ${old} version to replace`);
    writeFileSync(path, after);
    written.push(file);
  };
  const line = `version = "${old}"`;
  for (const file of MANIFESTS) edit(file, (text) => text.replace(line, `version = "${next}"`));
  // Only our own crates: a dependency from a registry can share the number.
  for (const file of LOCKS) {
    edit(file, (text) =>
      text
        .split("\n\n")
        .map((block) => (/^source = /m.test(block) ? block : block.replace(line, `version = "${next}"`)))
        .join("\n\n"),
    );
  }
  return written;
}

/**
 * Moves what was written by hand under Unreleased into the new section and adds
 * the notes generated from the commits.
 */
export function updateChangelog(text, version, date, notes) {
  const marker = "## [Unreleased]\n";
  const start = text.indexOf(marker);
  if (start < 0) throw new Error("CHANGELOG.md has no [Unreleased] section");
  const from = start + marker.length;
  const end = text.indexOf("\n## [", from);
  const hand = text.slice(from, end < 0 ? text.length : end).trim();
  // The first line of the generated notes is its own version heading.
  const generated = notes.trim().replace(/^##? .*\n?/, "").trim();
  const body = [hand, generated].filter(Boolean).join("\n\n");
  const rest = end < 0 ? "" : text.slice(end);
  return `${text.slice(0, from)}\n## [${version}] - ${date}\n\n${body}\n${rest}`;
}
