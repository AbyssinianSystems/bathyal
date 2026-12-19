# ADR-012: Strict Import Loading That Logs Every Missing Import

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj

## Context

A program can import an export Bathyal's guest DLLs do not have. Windows fails the load with a missing entry point. Stopping at the first missing import hides the rest and costs one run per import.

## Decision

Keep strict loading: a missing export fails the load, as on Windows. Before failing, the loader collects every unresolved import across the module graph and logs each as `DLL!name` or `DLL!#ordinal`. The load fails with the Windows status for a missing entry point, confirmed by a test captured on Windows. The "logged `STATUS_NOT_IMPLEMENTED` stub" rule applies to exports Bathyal declares but has not implemented, not to exports that do not exist.

## Consequences

- Behavior matches Windows; one run shows everything a program needs.
- Programs never run against silently invented exports.

## Alternatives Considered

- Resolve missing imports to logging stubs: runs further, but diverges from Windows and hides gaps until a call happens.

## Related

- Issue #26
- ADR-005
