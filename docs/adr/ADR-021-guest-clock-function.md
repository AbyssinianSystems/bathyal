# ADR-021: Guest Clock Reads Call a Host Clock Function, Without a System Call

Status: Approved
Date: 2026-12-23
Owners: Rihoj
Approvers: Rihoj

## Context

Every Windows clock read (`QueryPerformanceCounter`, `GetTickCount`, `GetTickCount64`, `GetSystemTimeAsFileTime`) was an NT call: a SIGSYS, the signal trampoline and the global NT lock (#66). In a cloud container that cost about 980 ns on one thread and 7 to 11 us per call with four threads competing for the lock. Message loops, games and DXVK read clocks constantly. Windows answers these from user mode.

## Decision

- `Platform::guest_clock` returns the address of a function that guest code calls directly: 64-bit code, Windows x64 convention, `u64 clock(u32 which)`, nanoseconds on the monotonic or wall clock. It reads the same clocks as `monotonic_ns` and `realtime_ns`, makes no system call, and does not depend on FS or GS. A backend without one returns `None`.
- The host passes the address in the start block (`abi::StartBlock::clock`). Guest ntdll exports the Bathyal-private `BathyalPerformanceCounter` and `BathyalSystemTime` over it, and kernel32's clock functions call those. With no function, ntdll makes the NT calls instead.
- 32-bit code reaches the function through a second far-call stub beside the system call stub (ADR-011).
- On Linux the function wraps the vDSO's `__vdso_clock_gettime`. When the kernel's clock source cannot be read from user mode, the vDSO makes a real `clock_gettime` system call. Syscall User Dispatch traps it, and the SIGSYS handler recognizes it by its address inside the vDSO and answers it without the NT lock.
- On Bathyal's own kernel the kernel maps a clock function of its own into each process, the way Linux maps the vDSO, or returns `None` until it has one.

## Consequences

- About 25 ns per read from 64-bit code and 115 ns from 32-bit code (the far call) in the same container, and threads no longer serialize.
- Guest clocks and the host's wait timeouts read one clock, so they cannot drift apart.
- `NtQueryPerformanceCounter` and `NtQuerySystemTime` stay, for programs that call them and for backends without a clock function.
- Programs that read `KUSER_SHARED_DATA` at 0x7FFE0000 themselves still fault. No test does; adding that page later does not conflict with this decision.
- `GetTickCount` and `GetSystemTimeAsFileTime` keep full resolution, finer than Windows' clock tick.

## Alternatives Considered

- A `KUSER_SHARED_DATA` page alone: its times are only as fresh as the last update, so it needs a host thread waking every tick, even when the guest is idle, and it does not give a high-resolution counter.
- A shared page with TSC scaling parameters, read with `rdtsc` in the guest: repeats what the vDSO does, needs its own calibration and drift correction against the host clock, and fails where the TSC is not usable.
- Only taking these calls out of the global lock: ends the contention, but every read still costs a signal.

## Related

- #66, #25
- ADR-002, ADR-004, ADR-010, ADR-011
- `platform-linux/src/clock.rs`, `guest/ntdll/src/clock.rs`, `nt/src/wow64_stub.rs`
- `tests/programs/clock.c`, `docs/syscalls.md` (Clocks)
