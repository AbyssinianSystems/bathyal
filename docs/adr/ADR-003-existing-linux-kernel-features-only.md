# ADR-003: Existing Linux Kernel Features Only

Status: Approved
Date: 2026-12-17
Owners: Rihoj
Approvers: Rihoj

## Context

Some Windows behavior is easier with kernel help (raw syscall interception, NT synchronization). Kernel modules and patches would tie Bathyal to custom kernels and rule out WSL2 and stock CI runners.

## Decision

Bathyal uses no Linux kernel modules or kernel patches. It uses existing kernel features only: Syscall User Dispatch, `ntsync`, Landlock, seccomp.

## Consequences

- Runs on WSL2 and GitHub's Ubuntu runners as shipped.
- Where a feature is missing on those kernels, Bathyal does without it (ADR-009).
- Minimum kernel is set by Syscall User Dispatch: Linux 5.11.

## Alternatives Considered

- None recorded when the decision was made. Backfilled from `CLAUDE.md` on 2026-12-19.

## Related

- `CLAUDE.md` (Architecture)
- ADR-004, ADR-009
