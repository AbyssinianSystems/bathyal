# ADR-010: WoW64 in One 64-bit Process

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj
Partly superseded by: ADR-011 (the `int 0x80` trap instruction only)

## Context

M4 runs 32-bit programs next to 64-bit ones. Options were a separate 32-bit host or running 32-bit code inside the 64-bit process, as Windows' WoW64 and Wine do.

## Decision

One 64-bit `bathyal` runs both. 32-bit code runs natively in compatibility mode (CS `0x23`), with everything it can see below 2 GB. ntdll, kernel32 and msvcrt are also built for `i686-pc-windows-gnu`. The i686 ntdll thunks its 32-bit structures to the 64-bit ABI in user mode, so `nt/` keeps one ABI and stays unaware of bitness except at process and thread setup. Each thread has a 64-bit TEB at the GS base and a 32-bit TEB at the FS base; the signal handler swaps FS with `rdfsbase`/`wrfsbase` (FSGSBASE required). The i686 ntdll gets its own `fs:[0]` exception dispatcher.

## Consequences

- One ABI in `nt/`; 32-bit work stays in the guest DLLs and `platform-linux`.
- FSGSBASE becomes a hard requirement for 32-bit programs.
- Every call whose structures differ by bitness needs a thunk.

## Alternatives Considered

- A separate 32-bit host process: a second ABI and a second backend build.

## Related

- `docs/wow64.md`
- `CLAUDE.md` (Open decisions, M4)
- ADR-011 supersedes the trap instruction
