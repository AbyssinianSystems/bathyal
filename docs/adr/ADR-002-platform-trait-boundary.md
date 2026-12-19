# ADR-002: NT Personality Behind a Platform Trait

Status: Approved
Date: 2026-12-17
Owners: Rihoj
Approvers: Rihoj

## Context

Bathyal runs on Linux first and on its own Rust kernel later. The NT personality (PE loader, object manager, NT calls) is the bulk of the code and must move between the two without rewriting.

## Decision

`nt/` talks to the machine only through the trait in `platform/` (memory, threads, sync, faults, syscall entry, files, time). Backends implement the trait: `platform-linux/` now, `kernel/` later. Only `platform-linux/` and `runner/` may call Linux APIs. When `nt/` needs something from the OS, the trait grows.

## Consequences

- The kernel track reuses `nt/` and the whole test suite unchanged.
- Every new OS need costs a trait method and a backend implementation.
- `nt/` and `platform/` can be `no_std` (ADR-007).

## Alternatives Considered

- None recorded when the decision was made. Backfilled from `CLAUDE.md` on 2026-12-19.

## Related

- `CLAUDE.md` (Architecture)
- ADR-007
