# Architecture Decision Records

Bathyal's technical decisions. Product-level decisions (what Bathyal is, its boundary in the portfolio) live in the org repository as Business Decision Records: `AbyssinianSystems/AbyssinianSystems`, `bdr/BDR-006-bathyal-open-source-runtime.md`. Cross-system interfaces would live in `AbyssinianSystems/Contracts`; Bathyal has none.

## Rules

These mirror the org's BDR rules, except the threshold.

- Write an ADR only when undoing the decision would be expensive (ADR-024). Otherwise say in the pull request that nothing new was settled.
- A pull request that adds or supersedes an ADR waits for Rihoj. The coordinator assigns the number.
- File name: `ADR-XXX-short-title.md`, lowercase kebab-case title.
- `XXX` is zero-padded and sequential (`001`, `002`). Never renumber.
- Status is one of `Draft`, `Approved`, `Superseded`, `Deprecated`.
- A superseded ADR names its replacement, and the replacement names what it supersedes.
- Each ADR has: status, decision date, owners and approvers, context, decision, consequences and tradeoffs, related records (issues, docs, tests).
- Change an Approved ADR only to mark it Superseded or Deprecated. A new decision gets a new ADR.
- Start from `_template.md`.

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [ADR-001](ADR-001-record-architecture-decisions.md) | Record Architecture Decisions | Superseded by ADR-024 |
| [ADR-002](ADR-002-platform-trait-boundary.md) | NT Personality Behind a Platform Trait | Approved |
| [ADR-003](ADR-003-existing-linux-kernel-features-only.md) | Existing Linux Kernel Features Only | Approved |
| [ADR-004](ADR-004-syscall-with-syscall-user-dispatch.md) | Guest ntdll Runs syscall, Trapped by Syscall User Dispatch | Approved |
| [ADR-005](ADR-005-windows-is-the-test-oracle.md) | Real Windows Is the Test Oracle | Approved |
| [ADR-006](ADR-006-no-microsoft-code-and-provenance.md) | No Microsoft Code; Provenance Before Porting | Superseded by ADR-018 |
| [ADR-007](ADR-007-windows-rs-metadata-and-no-std-core.md) | Win32 Types From windows-rs Metadata; no_std Core | Approved |
| [ADR-008](ADR-008-direct3d-via-dxvk-and-vkd3d-proton.md) | Direct3D via DXVK and vkd3d-proton | Approved |
| [ADR-009](ADR-009-futex-waits-instead-of-ntsync.md) | Futex Waits Instead of ntsync | Superseded by ADR-022 |
| [ADR-010](ADR-010-wow64-in-one-process.md) | WoW64 in One 64-bit Process | Approved |
| [ADR-011](ADR-011-wow64-far-call-syscall-stub.md) | 32-bit NT Calls via a Far Call to a 64-bit syscall Stub | Approved |
| [ADR-012](ADR-012-strict-import-loading.md) | Strict Import Loading That Logs Every Missing Import | Approved |
| [ADR-013](ADR-013-guest-environment-block.md) | Guest Environment From Fixed Defaults and --env | Approved |
| [ADR-014](ADR-014-msvcrt-in-rust.md) | Guest msvcrt in Original Rust, Only What Tests Call | Approved |
| [ADR-015](ADR-015-drive-c-is-the-working-directory.md) | Drive C: Is the Working Directory Until M7 | Approved |
| [ADR-016](ADR-016-window-state-in-guest-user32.md) | Window State in Guest user32; Tests Drive Their Own Input | Approved |
| [ADR-017](ADR-017-guest-dll-exception.md) | Guest DLLs Carry a GPL-3.0 Section 7 Exception for Guest Programs | Approved |
| [ADR-018](ADR-018-gpl3-compatible-sources-and-checked-provenance.md) | No Microsoft Code; Only GPL-3.0-Compatible Sources; Provenance Checked in CI | Approved |
| [ADR-019](ADR-019-drive-c-resolved-in-root.md) | Drive C: Paths Resolve Inside Its Root | Approved |
| [ADR-020](ADR-020-guest-memory-through-the-platform.md) | Guest Memory Access Through the Platform | Approved |
| [ADR-021](ADR-021-guest-clock-function.md) | Guest Clock Reads Call a Host Clock Function, Without a System Call | Approved |
| [ADR-022](ADR-022-waits-queue-on-their-objects.md) | Blocked Waits Queue on Their Objects | Approved |
| [ADR-023](ADR-023-wayland-display-wire-protocol.md) | Windows on Screen Through a Hand-Written Wayland Client | Approved |
| [ADR-024](ADR-024-record-decisions-that-are-expensive-to-undo.md) | Record Only Decisions That Are Expensive to Undo | Approved |
| [ADR-025](ADR-025-guest-programs-use-the-host-time-zone.md) | Guest Programs Use the Host's Time Zone | Approved |
| [ADR-026](ADR-026-read-only-on-the-host.md) | How Read-Only Is Stored on the Host | Approved |
