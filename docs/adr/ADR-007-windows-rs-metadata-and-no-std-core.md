# ADR-007: Win32 Types From windows-rs Metadata; no_std Core

Status: Approved
Date: 2026-12-17
Owners: Rihoj
Approvers: Rihoj

## Context

Hand-transcribed Win32 headers drift and invite copying. The NT personality and platform trait must also compile into Bathyal's own kernel, which has no Rust standard library.

## Decision

Win32 types, constants and signatures come from windows-rs metadata (the `windows-sys` crate), never hand-transcribed headers. `nt/` and `platform/` are `#![no_std]`; tests may use `std` through `nt/src/test_support.rs`.

## Consequences

- Layouts and constants match Microsoft's published metadata.
- Where windows-sys lacks a type at the needed size (for example `FILE_RENAME_INFORMATION` for WoW64), the layout is written out with asserts.
- `nt/` cannot lean on `std` collections or threads.

## Alternatives Considered

- None recorded when the decision was made. Backfilled from `CLAUDE.md` on 2026-12-19.

## Related

- `CLAUDE.md` (Architecture)
- ADR-002
