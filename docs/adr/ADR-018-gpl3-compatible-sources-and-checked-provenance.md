# ADR-018: No Microsoft Code; Only GPL-3.0-Compatible Sources; Provenance Checked in CI

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj
Supersedes: ADR-006

## Context

ADR-006 allowed porting from "GPL/LGPL-compatible projects". That phrase admits GPL-2.0-only code, which is GPL-compatible in the loose sense but cannot be combined with GPL-3.0. The kernel track makes this concrete: Linux, the obvious reference for K1, is GPL-2.0-only. ADR-017 adds a second limit: code under `guest/` carries an exception that only the copyright holder can grant.

ADR-006 also relied on people to keep `PROVENANCE.md` and SPDX headers complete. The dependency and license audit of 2026-12-19 found 17 tracked files missing from `PROVENANCE.md`, which claims to list every file.

## Decision

- Never disassemble, decompile or copy Microsoft binaries or leaked source. Sources are documentation, windows-rs metadata, behavior observed on real Windows, and projects whose license is compatible with GPL-3.0-or-later.
- Compatible means one of: MIT, BSD, ISC, Zlib, Apache-2.0, public domain or equivalent, LGPL-2.1-or-later, LGPL-3.0, GPL-2.0-or-later, GPL-3.0-or-later. GPL-2.0-only and LGPL-2.0-only code is never ported, in any directory.
- Under `guest/`, ported code must also allow the ADR-017 exception: permissive or LGPL code, never GPL code from another project.
- Anything ported gets a `PROVENANCE.md` entry with repository, path, commit and license before the commit lands; original code is marked original.
- Every source file has an SPDX line: `GPL-3.0-or-later`, or `GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception` under `guest/`.
- CI enforces what it can: `scripts/check-licensing.sh` fails on a tracked source file without the right SPDX line and on a tracked file missing from `PROVENANCE.md`; `cargo deny check` (`deny.toml`) fails on a dependency with a license outside the list above, on a source other than crates.io, and on a known advisory.

## Consequences

- Clean-room status stays auditable from `PROVENANCE.md`, and drift fails CI instead of waiting for an audit.
- Linux kernel code cannot be ported into `kernel/` or anywhere else; it can still be read for behavior, as documentation.
- Raven (GPL-3.0-or-later) code can be ported outside `guest/` only.
- Undocumented private layouts are still recorded as "general public knowledge, not checked against any source" and backed by tests where possible.
- Every new file needs a `PROVENANCE.md` row in the same commit.

## Alternatives Considered

- Keep ADR-006's wording and rely on review: that is how the gaps above happened.
- REUSE (`reuse lint`) instead of a script: a standard tool, but the `AdditionRef-` exception and the 84 captured output files would need a `REUSE.toml` first. Left for later.

## Related

- ADR-006 (superseded), ADR-017
- `PROVENANCE.md`, `deny.toml`, `scripts/check-licensing.sh`, `.github/workflows/ci.yml`
- `CLAUDE.md` (Rules)
- Org: `AbyssinianSystems/AbyssinianSystems` `bdr/BDR-008-bathyal-guest-dll-exception.md`
