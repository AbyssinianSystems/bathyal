# ADR-004: Guest ntdll Runs syscall, Trapped by Syscall User Dispatch

Status: Approved
Date: 2026-12-17
Owners: Rihoj
Approvers: Rihoj

## Context

Guest code must reach Bathyal for every NT call. The mechanism should match Windows' instruction path, catch raw system calls later (M10), and map onto a native kernel entry.

## Decision

Each `Nt*` export in guest ntdll is a Windows-shaped stub: `mov r10, rcx; mov eax, N; syscall; ret`, with `N` a Bathyal call number from `nt/src/abi.rs`. Arguments follow the Windows x64 system call convention. On Linux, Syscall User Dispatch turns the `syscall` into SIGSYS; the handler passes the call to `nt/` and writes the NTSTATUS into `rax`. On Bathyal's own kernel this becomes the native `syscall` entry and guest DLLs do not change.

## Consequences

- Same path as Windows; M10's raw syscalls use the same mechanism.
- One signal per call: slow. Per-thread selector setup.
- Call numbers are Bathyal's, not Windows' (Windows' change between builds).

## Alternatives Considered

- Host function-pointer table: fastest, but diverges from Windows, and M10 needs Syscall User Dispatch anyway.
- Trap instruction (`int3`, `ud2`): as slow as a signal and collides with debuggers.

## Related

- `docs/syscalls.md` (Path, Why this option)
- ADR-011 for the 32-bit path
