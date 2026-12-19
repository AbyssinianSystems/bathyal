# ADR-005: Real Windows Is the Test Oracle

Status: Approved
Date: 2026-12-17
Owners: Rihoj
Approvers: Rihoj

## Context

Documentation leaves much of Windows' behavior unspecified (last-error values, edge cases, output formatting). Bathyal needs a ground truth that does not come from Microsoft code.

## Decision

Behavior comes from tests. Each new API gets a MinGW-w64 test program in `tests/programs/` whose output and exit code are captured on real Windows into `tests/expected/`. CI diffs Bathyal's output against them for 64-bit and 32-bit builds. A test Bathyal cannot pass yet carries `// bathyal-pending: REASON` (`bathyal-pending-32`, `bathyal-skip-32` for i686); CI reports it PENDING and fails once it passes. No test, no claim that it works. Tests must not depend on Linux details. Only what the current milestone's tests call is implemented; every other export is a logged `STATUS_NOT_IMPLEMENTED` stub.

## Consequences

- Every compatibility claim has a recorded Windows result behind it.
- Captures need a Windows machine; the cloud container has none, so captures run in WSL (`scripts/diff-run.sh --capture`).
- Under WSL interop stdout is always a pipe, so console behavior has no oracle yet.
- The same suite runs unchanged on Bathyal's own kernel.

## Alternatives Considered

- None recorded when the decision was made. Backfilled from `CLAUDE.md` on 2026-12-19.

## Related

- `CLAUDE.md` (Rules, Commands)
- `scripts/diff-run.sh`, `scripts/build-tests.sh`
