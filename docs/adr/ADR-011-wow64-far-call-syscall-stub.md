# ADR-011: 32-bit NT Calls via a Far Call to a 64-bit syscall Stub

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj

## Context

ADR-010 chose `int 0x80` as the 32-bit trap, intercepted by Syscall User Dispatch. That depends on Linux ia32 emulation being enabled, which some kernels turn off (`ia32_emulation=0`), and Bathyal's own kernel would need an `int 0x80` handler.

## Decision

The i686 ntdll thunk far-calls a 64-bit stub (CS `0x33`) that runs `syscall`, trapped by Syscall User Dispatch like any 64-bit call, then far-returns to CS `0x23`. The stub page is mapped below 4 GB, read-execute, outside the guest-freeable VM table. No `int 0x80` remains in guest code.

## Consequences

- Matches real WoW64; no dependency on Linux ia32 emulation.
- One trap path for both bitnesses; the own kernel needs no `int 0x80` handler.
- What a 64-bit guest's `int 0x80` does is decided separately (Windows raises an access violation).
- Implementation is tracked in #31; until it lands, `docs/wow64.md` still describes `int 0x80`.

## Alternatives Considered

- Keep `int 0x80` (ADR-010): works on WSL2's 6.6 kernel, but depends on ia32 emulation.

## Related

- Issue #31
- Supersedes: ADR-010 (trap instruction only)
- `docs/wow64.md`
