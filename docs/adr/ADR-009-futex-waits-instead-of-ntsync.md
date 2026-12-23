# ADR-009: Futex Waits Instead of ntsync

Status: Superseded by ADR-022
Date: 2026-12-18
Owners: Rihoj
Approvers: Rihoj

## Context

M2 planned `ntsync` for NT wait semantics, especially wait-all. Neither WSL2's 6.6 kernel nor the GitHub CI runner has it, so it could not be tested.

## Decision

Waits use futexes. NT state sits behind one lock; a wait checks and acquires its objects under the lock, so wait-all takes every object at once or none, and otherwise blocks on one process-wide generation word that every signal, release and thread exit bumps.

## Consequences

- Correct and testable on every machine Bathyal runs on.
- Every waiter wakes on every change: simple, not fast.
- Revisit when `ntsync` is available on the dev and CI kernels.

## Alternatives Considered

- `ntsync`: untestable on WSL2 and CI (ADR-003 rules out shipping a module).

## Related

- `docs/syscalls.md` (Threads, Known limits)
- `CLAUDE.md` (M2 note, Known hard problems)
