# ADR-006: No Microsoft Code; Provenance Before Porting

Status: Superseded by ADR-018
Date: 2026-12-17
Owners: Rihoj
Approvers: Rihoj

## Context

Bathyal is GPL-3.0-or-later and public. Copying or deriving from Microsoft binaries or leaked source would taint the project. Ported code from other projects must be license-compatible and traceable.

## Decision

Never disassemble, decompile or copy Microsoft binaries or leaked source. Sources are documentation, windows-rs metadata, behavior observed on real Windows, and GPL/LGPL-compatible projects. Anything ported (Raven, Wine or another project) gets a `PROVENANCE.md` entry with repository, path, commit and license before the commit lands; original code is marked original. Every source file has `// SPDX-License-Identifier: GPL-3.0-or-later`.

## Consequences

- Clean-room status is auditable from `PROVENANCE.md`.
- Undocumented private layouts are recorded as "general public knowledge, not checked against any source" and backed by tests where possible.
- Some behavior takes longer to reach without reference code.

## Alternatives Considered

- None recorded when the decision was made. Backfilled from `CLAUDE.md` on 2026-12-19.

## Related

- `CLAUDE.md` (Rules)
- `PROVENANCE.md`
- Org: `AbyssinianSystems/AbyssinianSystems` `bdr/BDR-006-bathyal-open-source-runtime.md`
