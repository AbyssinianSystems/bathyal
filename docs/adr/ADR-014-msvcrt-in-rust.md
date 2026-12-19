# ADR-014: Guest msvcrt in Original Rust, Only What Tests Call

Status: Approved
Date: 2026-12-18
Owners: Rihoj
Approvers: Rihoj

## Context

The default MinGW CRT imports `msvcrt.dll`. Bathyal needs one, written without Microsoft code and in step with ADR-005's scope rule.

## Decision

Guest msvcrt is original Rust in `guest/msvcrt`, implementing only what the test programs call (now including the SQLite shell). It keeps msvcrt's documented `_iobuf` layout, flags and 20 `_iob` entries because MinGW's static code touches them directly, and formats floating point as msvcrt does, checked against Windows captures. Everything else logs `STATUS_NOT_IMPLEMENTED`.

## Consequences

- No C toolchain in the guest build and no third-party CRT to track for provenance.
- Each new program can surface missing CRT functions; they are added with a test.
- Layout compatibility with MinGW's static library is a constraint on every change.

## Alternatives Considered

- None recorded when the decision was made. Backfilled from `CLAUDE.md` on 2026-12-19.

## Related

- `docs/syscalls.md` (C runtime)
- `docs/handoff.md` (CRT startup)
- ADR-005, ADR-006
