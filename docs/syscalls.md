# Guest-to-host call path

Decided 2026-12-17 by Rihoj: real `syscall` instructions, trapped on Linux with Syscall User Dispatch.

## Path

```
hello.exe -> kernel32.dll (guest) -> ntdll.dll (guest) -> syscall -> SIGSYS -> nt/ -> platform-linux
```

1. Guest `kernel32.dll` does what Windows' does: thin wrappers over `ntdll.dll` exports (`WriteFile` calls `NtWriteFile`, `ExitProcess` calls `NtTerminateProcess`).
2. Each `Nt*` export in guest `ntdll.dll` is a stub shaped like Windows': `mov r10, rcx; mov eax, N; syscall; ret`. `N` is a Bathyal call number from `nt/src/abi.rs`, not a Windows number. Windows numbers change between builds and are undocumented.
3. Arguments follow the Windows x64 system call convention: `r10`, `rdx`, `r8`, `r9`, then the guest stack from `rsp+0x28`. The result (an NTSTATUS) comes back in `rax`.
4. On Linux, Syscall User Dispatch (`prctl(PR_SET_SYSCALL_USER_DISPATCH)`, Linux 5.11+) makes every `syscall` raise SIGSYS while a selector byte says BLOCK. `platform-linux` sets BLOCK just before jumping into the guest.
5. The SIGSYS handler sets the selector to ALLOW (so Bathyal's own Linux calls go through), passes the call to `nt::syscalls::Nt`, writes the NTSTATUS into the saved `rax`, sets BLOCK again and returns.
6. Returning from a signal is itself a system call (`rt_sigreturn`). The handler is installed with Bathyal's own restorer, `bathyal_sigreturn`, and that few-byte region is the one range Syscall User Dispatch always allows.

On Bathyal's own kernel, step 4 onward becomes the kernel's native `syscall` entry. Guest DLLs do not change.

## Why this option

| Option | For | Against |
| --- | --- | --- |
| `syscall` + Syscall User Dispatch (chosen) | Same instruction path as Windows; the same mechanism catches raw system calls in M10; maps directly onto a native kernel `syscall` entry | One signal per call, so slow; per-thread selector setup in M2 |
| Host function-pointer table | Fastest, no signals | Diverges from Windows; M10 needs Syscall User Dispatch anyway |
| Trap instruction (`int3`, `ud2`) | Reuses the fault path M2 needs for SEH | Slow like a signal; collides with debuggers |

## Calls

| Number | Call | Notes |
| --- | --- | --- |
| 0x0001 | `NtTerminateProcess` | Current-process handle (-1) exits; null handle is a no-op with one thread |
| 0x0002 | `NtWriteFile` | Synchronous only; event, APC or byte offset logs `STATUS_NOT_IMPLEMENTED` |
| 0x0003 | `NtDeviceIoControlFile` | Only `IOCTL_BATHYAL_CONSOLE_WRITE` (Bathyal-private, used by `WriteConsoleW`) |
| 0x0004 | `NtAllocateVirtualMemory` | Current process only; `MEM_RESERVE`, `MEM_COMMIT`; no `ZeroBits` |
| 0x0005 | `NtFreeVirtualMemory` | `MEM_DECOMMIT`, `MEM_RELEASE` |
| 0x0006 | `NtProtectVirtualMemory` | Committed pages only; no `PAGE_GUARD`, `PAGE_NOCACHE`, `PAGE_WRITECOMBINE` yet |
| 0x0007 | `NtQueryVirtualMemory` | `MemoryBasicInformation` only |
| 0x0008 | `NtContinue` | Restores what `ContextFlags` names: control, integer, floating point; no `TestAlert` |
| 0x0009 | `NtRaiseException` | Second chance only (guest ntdll found no handler): logs and exits with the code |
| 0x000A | `NtTerminateThread` | Current thread (-2) only; the last thread to end ends the process with its status |
| 0x000B | `NtWaitForSingleObject` | Threads, events, mutants, semaphores; relative or no timeout; alertable waits behave as plain ones (no APCs yet) |
| 0x000C | `NtClose` | Any handle; the pseudo handles -1 and -2 succeed and stay valid |
| 0x000D | `NtQueryInformationThread` | Bathyal-private class 0x1000 only: the exit status (`GetExitCodeThread`) |
| 0x000E | `NtDelayExecution` | Relative intervals; zero yields |
| 0x000F | `NtCreateEvent` | Unnamed only (no object attributes) |
| 0x0010 | `NtSetEvent` | |
| 0x0011 | `NtResetEvent` | |
| 0x0012 | `NtCreateMutant` | Unnamed only |
| 0x0013 | `NtReleaseMutant` | |
| 0x0014 | `NtCreateSemaphore` | Unnamed only |
| 0x0015 | `NtReleaseSemaphore` | |
| 0x0016 | `NtWaitForMultipleObjects` | Up to 64 handles, wait any or all; same limits as `NtWaitForSingleObject` |
| 0x1001 | `BathyalCreateThread` | Bathyal-private: start routine, argument, flags (none yet), stack commit and reservation, out handle and id |
| 0x1002 | `BathyalWaitOnAddress` | Bathyal-private: block while a u32 holds a value (a futex on Linux) |
| 0x1003 | `BathyalWakeAddress` | Bathyal-private: wake threads blocked on an address |
| 0x1000 | `BathyalNotImplemented` | Bathyal-private: a guest stub reports its name; the host logs it and returns `STATUS_NOT_IMPLEMENTED` |

## Process start

The host does not jump to the executable's entry point. It enters guest ntdll's `BathyalProcessStart` (the role `LdrInitializeThunk` plays on Windows) with a start block (`nt/src/abi.rs`, `StartBlock`). For each module, dependencies first, ntdll runs its TLS callbacks and then its DLL entry point with `DLL_PROCESS_ATTACH`; a DLL entry returning FALSE ends the process with `STATUS_DLL_INIT_FAILED`. ntdll's own entry is not called, as on Windows. Then it calls the executable's entry point with the PEB and exits with its return value.

The executable's implicit TLS gets index 0 and one block (`TEB.ThreadLocalStoragePointer`). A DLL with a TLS directory fails to start for now.

## Virtual memory

`nt/src/vm.rs` keeps the process address space: each allocation starts on a 64K boundary, and each page is reserved or committed with a Windows protection. A private allocation is one host mapping rounded up to 64K, so the rest of its last 64K block stays unusable, as on Windows. Images, the stack, PEB, TEB and process parameters are all in the table, so `VirtualQuery` sees them. Image pages report Windows' image protections: headers read-only, code `PAGE_EXECUTE_READ`, writable sections `PAGE_WRITECOPY`. `tests/programs/vmem.c` covers what is implemented.

Gaps: memory Bathyal maps for itself is not in the table, so a query can report it as part of a free region. Writable image pages stay `PAGE_WRITECOPY` after a write (Windows switches them to `PAGE_READWRITE`). The stack does not grow and has no `PAGE_GUARD` page; its lowest page is reserved instead.

## Exceptions

A fault in guest code (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP on Linux) reaches `GuestHandler::fault` with the guest's registers. `nt/src/exception.rs` turns it into an exception record and a CONTEXT, as Windows reports them, writes both below the faulting stack pointer, and resumes the thread in guest ntdll's `BathyalExceptionDispatcher(record, context)`. That entry point is Bathyal-private: Windows' `KiUserExceptionDispatcher` has an undocumented convention. A fault in Bathyal itself still crashes normally.

Dispatch runs in guest ntdll (`guest/ntdll/src/seh.rs`), written from Microsoft's documentation of x64 exception handling: vectored handlers, then frame-based handlers found through each image's `.pdata` and `.xdata`, then the filter `SetUnhandledExceptionFilter` set. A handler that continues execution resumes through `NtContinue`. `RaiseException` takes the same path from `RtlRaiseException`. `__C_specific_handler` lives in ntdll; kernel32 and msvcrt forward to it, and kernel32 also forwards `RtlRaiseException` and `RtlUnwindEx`. If nothing handles an exception, `NtRaiseException` (second chance) logs it and the process exits with the exception code.

Each thread keeps the dispatch in progress in Bathyal's private area past the end of its TEB (`abi::TEB_BATHYAL_PRIVATE`); the vectored list is shared under a lock and handlers run without it.

Limits: `RtlUnwindEx` works only during dispatch, as `__C_specific_handler` uses it; epilogs are not recognized while unwinding; nested exceptions get no special handling; a stack overflow while delivering an exception ends the process. Untranslated faults (anything but access violation, illegal instruction, integer divide by zero and breakpoint) end the process with `STATUS_UNHANDLED_EXCEPTION`.

## Threads

Each guest thread runs on its own host thread, with its own Syscall User Dispatch selector byte, signal stack and GS base; one handler object answers every thread. `BathyalCreateThread` allocates the thread's stack, TEB (with room for Bathyal's private area) and a copy of the executable's implicit TLS block, then the platform starts it in guest ntdll's `BathyalThreadStart(start, argument)` (the role `RtlUserThreadStart` plays on Windows). That runs every TLS callback and DLL entry point with `DLL_THREAD_ATTACH`, then the start routine, then `RtlExitUserThread` with its return value, which runs them with `DLL_THREAD_DETACH` and calls `NtTerminateThread`. The ended thread's host thread returns from its guest entry and finishes; its stack, TEB and TLS block are released.

NT state (handles, address space, threads, events, mutants, semaphores) sits behind one lock built on the platform's wait and wake. Waits and sleeps run outside it. A wait checks and acquires its objects under the lock, so waiting for all of several objects takes them at once or not at all; otherwise it blocks on a process-wide generation word (a futex on Linux) that every signal, release and thread exit bumps. Every waiter wakes to recheck on each change: simple and correct, not fast. A mutant whose owner has ended is abandoned: the next wait takes it and reports `WAIT_ABANDONED`. `tests/programs/sync.c` covers events, mutexes and semaphores. kernel32 critical sections block through `BathyalWaitOnAddress`, so they need no kernel object. `tests/programs/threads.c` covers what is implemented.

Limits: no suspended creation, security attributes or `TerminateThread` of another thread; no named objects; DLL thread notifications are not serialized by a loader lock; `TlsAlloc` and `TlsFree` clear the slot only in the calling thread (Windows clears it in every thread) and there are no TLS expansion slots; a thread's ending wakes waiters even when the exit code comes from the last thread ending the process.

## Known limits

- msvcrt's heap and `_onexit` list assume one thread: a multithreaded program that uses the C runtime can corrupt them. `ntsync` is not used: neither WSL2's 6.6 kernel nor the CI runner has it, so it could not be tested. Waits use futexes and one generation word for the whole process.
- Guest pointers passed to system calls are not validated; a bad pointer crashes Bathyal instead of returning `STATUS_ACCESS_VIOLATION`. M2.
- Linux keeps 8 bits of an exit status, and so does WSL interop. The harness compares full 32-bit codes anyway: Windows codes come from `cmd.exe`'s `ERRORLEVEL`, Bathyal's from `bathyal --exit-code-file`. `tests/programs/exit_code.c` guards this.
- `WriteConsoleW` succeeding on a real console has no Windows oracle yet: under WSL, Windows never sees a console. Bathyal's console path is covered by unit tests only. ConPTY capture is planned around M5.
- `RtlNtStatusToDosError` is verified against Windows only for `ERROR_INVALID_HANDLE` (6) and `ERROR_INVALID_FUNCTION` (1), by `tests/programs/errors.c`.
