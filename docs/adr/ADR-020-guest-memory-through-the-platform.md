# ADR-020: Guest Memory Access Through the Platform

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj

## Context

`nt/` used guest pointers directly. A bad pointer passed to a system call faulted inside the SIGSYS handler, where every signal is blocked, so the kernel ended the process with no log and no Windows exit code (#6, #16). On Windows the same call fails instead, because the kernel probes a caller's buffer and catches the fault: mostly with `STATUS_ACCESS_VIOLATION` (`ERROR_NOACCESS`, 998, from kernel32), and for the data of a file write with `ERROR_INVALID_USER_BUFFER` (1784), per the `bad_pointers` capture. Real programs rely on that, and on WoW64 the same holds for the 32-bit thunks, which run in user mode on both systems.

Guest code shares Bathyal's address space (docs/security.md), so this is robustness, not a security boundary.

## Decision

- The platform trait gets `read_guest(addr, buf)` and `write_guest(addr, bytes)`. They copy without faulting and fail on any byte that is not readable or writable under the page protections.
- The Linux backend implements them with `process_vm_readv` and `process_vm_writev` on its own process. The kernel checks the range and page protections and returns `EFAULT`; nothing faults in Bathyal. Bathyal's own kernel implements them with its native user-copy routines.
- Every guest pointer in `nt/` goes through `nt/src/guest.rs` (`read`, `write`, `read_bytes`, `write_bytes`), which turns a failure into `STATUS_ACCESS_VIOLATION`; `NtWriteFile` to a file maps a bad data buffer to `STATUS_INVALID_USER_BUFFER`. File reads and writes go through a 64K bounce buffer; a read that cannot reach the guest buffer fails and leaves the file position where it was.
- Exception delivery writes the record and context onto the guest stack the same way, so a stack the guest unmapped ends delivery with a log line instead of a host fault.
- The i686 ntdll's WoW64 thunks copy their caller's arguments and results through a Bathyal-private call, `NT_BATHYAL_COPY_MEMORY`, so a bad 32-bit pointer fails the call too.

## Consequences

- A bad pointer behaves like Windows for every implemented call, on both bitnesses, checked by `tests/programs/bad_pointers.c`.
- Each guest pointer costs a host system call on Linux. The M3 workload (sqlite) shows no measurable change; revisit with an in-process copy with fault fixups if a profile points here.
- Windows probes all buffers before acting. Bathyal reads inputs first and writes outputs after, so a call whose output pointer is bad can still have taken effect (for example, a thread already started). Windows has the same window for buffers a caller frees concurrently.

## Alternatives Considered

- Validate pointers against the VM table before use: racy (another thread can free the memory between check and use) and misses memory Bathyal maps outside the table.
- Catch host faults in a known copy routine and resume at a fixup address: fastest, but needs the fault signals unblocked inside the SIGSYS handler and per-architecture assembly. Kept as the optimization path.

## Related

- #6, #16, docs/security.md, docs/syscalls.md
- `nt/src/guest.rs`, `platform/src/lib.rs`, `guest/ntdll/src/wow64.rs`
- `tests/programs/bad_pointers.c`
