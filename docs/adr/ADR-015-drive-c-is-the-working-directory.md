# ADR-015: Drive C: Is the Working Directory Until M7

Status: Approved
Date: 2026-12-18
Owners: Rihoj
Approvers: Rihoj

## Context

M3 programs need files on a drive. A real C: prefix is M7 work. Tests must keep their files inside the empty directory the harness gives them, on both sides.

## Decision

Until M7, the host working directory stands in for the root of drive C:, and the process starts with `C:\` as its current directory. kernel32 turns every Win32 name into a full path and then into `\??\C:\...`; `nt/` accepts only names on C:, and `..` stops at the root. `GetTempPathW` returns `C:\`. Other drives, UNC and device names, and `SetCurrentDirectoryW` are not implemented.

## Consequences

- Tests stay hermetic on Windows and Bathyal.
- Replaced when M7 brings a real prefix; that needs its own ADR.

## Alternatives Considered

- None recorded when the decision was made. Backfilled from `CLAUDE.md` on 2026-12-19.

## Related

- `docs/syscalls.md` (Drive C:)
- `CLAUDE.md` (M3 note)
