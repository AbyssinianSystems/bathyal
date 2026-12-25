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
| 0x0002 | `NtWriteFile` | Synchronous only; event or APC logs `STATUS_NOT_IMPLEMENTED`; byte offsets on files only |
| 0x0003 | `NtDeviceIoControlFile` | Only the Bathyal-private `IOCTL_BATHYAL_CONSOLE_*` codes: write, read, get and set the mode, and the screen size |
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
| 0x0017 | `NtCreateFile` | Files and directories on drive C: (see Drive C:), delete-on-close for files; share access ignored, of the attributes only read-only kept |
| 0x0018 | `NtOpenFile` | As `NtCreateFile` with `FILE_OPEN` |
| 0x0019 | `NtReadFile` | Files and standard input, synchronous; byte offsets on files only. Typed lines end in CR LF, and Ctrl+Z or the terminal's Ctrl+D ends the input |
| 0x001A | `NtQueryInformationFile` | `FileBasicInformation` (times and attributes), `FileStandardInformation`, `FilePositionInformation`, `FileInternalInformation` (the host's inode number) |
| 0x001B | `NtSetInformationFile` | `FileBasicInformation` (last access and last write times, read-only), `FilePositionInformation`, `FileEndOfFileInformation`, `FileRenameInformation` |
| 0x001C | `NtQueryDirectoryFile` | `FileDirectoryInformation`, one entry per call, `*` and `?` wildcards |
| 0x001D | `NtDeleteFile` | A file or an empty directory |
| 0x001E | `NtQuerySystemTime` | kernel32 reads the clock without it (see Clocks) |
| 0x001F | `NtQueryPerformanceCounter` | A 10 MHz counter from the host's monotonic clock; kernel32 reads it without this call (see Clocks) |
| 0x0020 | `NtQuerySystemInformation` | `SystemBasicInformation`, with only `NumberOfProcessors` filled in (at most 64; at most 32 for a 32-bit process, one per affinity mask bit, not checked on Windows because the capture machine has 20) |
| 0x0021 | `NtFlushBuffersFile` | Files (written to disk) and standard streams (already written through) |
| 0x0022 | `NtLockFile` | Byte-range locks; without FailImmediately it waits for an unlock or close; see Files |
| 0x0023 | `NtUnlockFile` | |
| 0x0024 | `NtQueryVolumeInformationFile` | `FileFsDeviceInformation` (what `GetFileType` needs) and `FileFsVolumeInformation` (only the serial number, made from the host's device number) |
| 0x0025 | `NtQueryInformationProcess` | `ProcessTimes` of the current process only (`GetProcessTimes`, see Clocks) |
| 0x1001 | `BathyalCreateThread` | Bathyal-private: start routine, argument, flags (none yet), stack commit and reservation, out handle and id |
| 0x1002 | `BathyalWaitOnAddress` | Bathyal-private: block while a u32 holds a value (a futex on Linux) |
| 0x1003 | `BathyalWakeAddress` | Bathyal-private: wake threads blocked on an address |
| 0x1005 | `BathyalQueryTimeZone` | Bathyal-private: the host's time zone as a `TIME_ZONE_INFORMATION` (see Time zone) |
| 0x1000 | `BathyalNotImplemented` | Bathyal-private: a guest stub reports its name; the host logs it and returns `STATUS_NOT_IMPLEMENTED` |

## Process start

The host does not jump to the executable's entry point. It enters guest ntdll's `BathyalProcessStart` (the role `LdrInitializeThunk` plays on Windows) with a start block (`nt/src/abi.rs`, `StartBlock`). For each module, dependencies first, ntdll runs its TLS callbacks and then its DLL entry point with `DLL_PROCESS_ATTACH`; a DLL entry returning FALSE ends the process with `STATUS_DLL_INIT_FAILED`. ntdll's own entry is not called, as on Windows. Then it calls the executable's entry point with the PEB and exits with its return value.

The executable's implicit TLS gets index 0 and one block (`TEB.ThreadLocalStoragePointer`). A DLL with a TLS directory fails to start for now.

## Virtual memory

`nt/src/vm.rs` keeps the process address space: each allocation starts on a 64K boundary, and each page is reserved or committed with a Windows protection. A private allocation is one host mapping rounded up to 64K, so the rest of its last 64K block stays unusable, as on Windows. Images, the stack, PEB, TEB and process parameters are all in the table, so `VirtualQuery` sees them. Image pages report Windows' image protections: headers read-only, code `PAGE_EXECUTE_READ`, writable sections `PAGE_WRITECOPY`. `tests/programs/vmem.c` covers what is implemented.

A range that wraps or ends past the top of user memory fails with `STATUS_INVALID_PARAMETER` before anything else is checked, except `NtProtectVirtualMemory`'s protection. A range that starts in an allocation and leaves it fails with `STATUS_CONFLICTING_ADDRESSES`, or `STATUS_UNABLE_TO_FREE_VM` for a free. In a 32-bit process the limit is still the 64-bit one, and the addresses above 2 GB behave like one reservation that cannot be changed. `tests/programs/vmem_wrap.c` covers these.

Limits: releasing part of an allocation through `NtFreeVirtualMemory` is a logged `STATUS_NOT_IMPLEMENTED`. A range that starts outside every allocation returns `STATUS_MEMORY_NOT_ALLOCATED`; only its Win32 error is confirmed on Windows.

Gaps: memory Bathyal maps for itself is not in the table, so a query can report it as part of a free region. Writable image pages stay `PAGE_WRITECOPY` after a write (Windows switches them to `PAGE_READWRITE`). The stack does not grow and has no `PAGE_GUARD` page; its lowest page is reserved instead.

## Exceptions

A fault in guest code (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP on Linux) reaches `GuestHandler::fault` with the guest's registers. `nt/src/exception.rs` turns it into an exception record and a CONTEXT, as Windows reports them, writes both below the faulting stack pointer, and resumes the thread in guest ntdll's `BathyalExceptionDispatcher(record, context)`. That entry point is Bathyal-private: Windows' `KiUserExceptionDispatcher` has an undocumented convention. A fault in Bathyal itself still crashes the process, after one log line with the signal, faulting address, `rip` and the system call being answered, if any. Fault signals stay unblocked inside both handlers so such a fault reaches the handler at all; with them blocked, the kernel kills the process without running it.

Dispatch runs in guest ntdll (`guest/ntdll/src/seh.rs`), written from Microsoft's documentation of x64 exception handling: vectored handlers, then frame-based handlers found through each image's `.pdata` and `.xdata`, then the filter `SetUnhandledExceptionFilter` set. A handler that continues execution resumes through `NtContinue`. `RaiseException` takes the same path from `RtlRaiseException`. `__C_specific_handler` lives in ntdll; kernel32 and msvcrt forward to it, and kernel32 also forwards `RtlRaiseException` and `RtlUnwindEx`. If nothing handles an exception, `NtRaiseException` (second chance) logs it and the process exits with the exception code.

A 32-bit thread takes the x86 path (`docs/wow64.md`). The platform reports whether the guest ran in compatibility mode at the fault; nt then writes a `WOW64_CONTEXT` and an `EXCEPTION_RECORD32` (`nt/src/exception32.rs`) and passes their addresses on the stack, stdcall. The i686 ntdll (`guest/ntdll/src/seh32.rs`) runs the vectored handlers, then the registration chain from `fs:[0]`, then the top-level filter. Each record must be 4-byte aligned and inside the TIB's stack bounds, and a walk stops after 4096 records. `RtlUnwind` calls the handlers of the records above its target with `EXCEPTION_UNWINDING` set, unlinks them and returns; kernel32 forwards it. `NtContinue` and `NtRaiseException` read the x86 layouts from a 32-bit process. Segment selectors are never taken from a guest context.

Delivery writes only inside the thread's stack as nt recorded it at creation, not as the guest-writable TIB says, and clears the direction flag before the dispatcher runs.

No record of a dispatch in progress is kept: `RtlUnwindEx` finds the interrupted code by walking the stack through the unwind data of ntdll's entry points. The vectored list is shared under a lock and handlers run without it.

Limits: on x86, SafeSEH handler tables and SEHOP chain validation are not checked, and nested exceptions and collided unwinds are not marked (Windows wraps each handler call in a frame of its own). `RtlUnwindEx` needs a target frame and does not restore registers from the jump buffer of a `STATUS_LONGJUMP` record; `RtlVirtualUnwind` does not take context pointers; an x64 unwind from a termination handler past the unwind that called it (a collided unwind) logs `STATUS_NOT_IMPLEMENTED` and ends the process, and an exception raised in a termination handler is also offered to frames that unwind already finished; epilogs are not recognized while unwinding; nested exceptions are dispatched but not marked as nested; a stack overflow while delivering an exception ends the process. Untranslated faults (anything but access violation, illegal instruction, integer divide by zero and breakpoint) end the process with `STATUS_UNHANDLED_EXCEPTION`.

## Threads

Each guest thread runs on its own host thread, with its own Syscall User Dispatch selector byte, signal stack and GS base; one handler object answers every thread. `BathyalCreateThread` allocates the thread's stack, TEB (with room for Bathyal's private area) and a copy of the executable's implicit TLS block, then the platform starts it in guest ntdll's `BathyalThreadStart(start, argument)` (the role `RtlUserThreadStart` plays on Windows). That runs every TLS callback and DLL entry point with `DLL_THREAD_ATTACH`, then the start routine, then `RtlExitUserThread` with its return value, which runs them with `DLL_THREAD_DETACH` and calls `NtTerminateThread`. The ended thread's host thread returns from its guest entry and finishes; its stack, TEB and TLS block are released.

NT state (handles, address space, threads, events, mutants, semaphores) sits behind one lock built on the platform's wait and wake. Waits and sleeps run outside it. A wait checks and acquires its objects under the lock, so waiting for all of several objects takes them at once or not at all; otherwise it queues on each object and blocks on a word of its own (a futex on Linux). Whoever signals an object satisfies the queued waits it allows, oldest first, takes the objects for them and wakes only those threads (`nt/src/waits.rs`, ADR-022). A mutant whose owner has ended is abandoned: the next wait takes it and reports `WAIT_ABANDONED`. `tests/programs/sync.c` covers events, mutexes and semaphores, `tests/programs/waiters.c` many threads waiting on one object. kernel32 critical sections block through `BathyalWaitOnAddress`, so they need no kernel object. `tests/programs/threads.c` covers what is implemented.

Limits: no suspended creation, security attributes or `TerminateThread` of another thread; no named objects; DLL thread notifications are not serialized by a loader lock; `TlsAlloc` and `TlsFree` clear the slot only in the calling thread (Windows clears it in every thread) and there are no TLS expansion slots; `FlsFree` runs the callback for the calling thread's value only (Windows: for every thread's), and whether Windows runs those callbacks before or after the `DLL_THREAD_DETACH` calls is not checked; a thread's ending wakes waiters even when the exit code comes from the last thread ending the process.

## Clocks

kernel32's clock functions make no system call (ADR-021). The start block carries the address of a 64-bit host function that returns nanoseconds on the monotonic or wall clock (`Platform::guest_clock`); guest ntdll calls it for `BathyalPerformanceCounter` and `BathyalSystemTime`, from 32-bit code through a far-call stub, and kernel32 builds `QueryPerformanceCounter`, `GetTickCount`, `GetSystemTimeAsFileTime` and the rest on those. On Linux the function wraps the vDSO's `clock_gettime`, so it runs with the selector at BLOCK. If the kernel's clock source cannot be read from user mode, the vDSO makes a real system call, which the SIGSYS handler answers by itself, without the NT lock. `tests/programs/clock.c` covers what is implemented.

Limits: `GetTickCount` and `GetSystemTimeAsFileTime` have full resolution, not Windows' clock tick; nothing is mapped at `KUSER_SHARED_DATA`'s address.

### Process times

`GetProcessTimes` reports when the process started and the processor time its threads have used (`Platform::cpu_times`, `getrusage` on Linux), for the current process only (`tests/programs/process_times.c`). Limits: the times include what Bathyal itself uses to load the program and answer its system calls, mostly as user time.

### Time zone

A program gets the host's time zone (`Platform::time_zone`, ADR-025). On Linux that is `TZ` if set, else `/etc/localtime`, read once per process: `TZ=Europe/Berlin bathyal program.exe` picks another. The `TZ` variable itself does not reach the program (ADR-013); `--env TZ=...` sets the one its C runtime reads. A zone that cannot be read is logged and counts as UTC. `platform-linux/src/time_zone.rs` takes the rule at the end of the zone's file, the one in force from now on, because Windows' `TIME_ZONE_INFORMATION` holds one rule and applies it to every year. A rule Windows cannot write exactly, such as the Friday after the fourth Thursday, is right for the current year.

Tests do not depend on the host's zone: `tests/programs/timezone.c` passes its own zones and checks the host's only against itself, and `tests/programs/sqlite_official_time.c` sets `TZ` for the program on both sides.

Limits: zone names are the short ones (`MST`), not Windows' ("Mountain Standard Time"); a zone whose law changes during the year has its new rule all year; `GetTimeZoneInformation` and `SystemTimeToTzSpecificLocalTime` are the only calls, and `msvcrt`'s `_localtime64` is still a stub.

## Files

`nt/src/files.rs` resolves a Windows name onto a host path: names are on drive C: (below), with `\` or `/` between components, and each component is found without regard to case (the exact name first, then a scan of its directory). The platform does the host I/O (`open_file`, `read_at`, `write_at`, `read_dir`, `rename` and so on) and reports failures as portable error kinds, which nt turns into the NTSTATUS Windows gives. Each handle keeps its own file position. Directory listings are sorted as NTFS returns them, `.` and `..` first, then by upcased name. kernel32 builds `CreateFileW`, `ReadFile`, `SetFilePointerEx`, `FindFirstFileW` and the rest from these calls, including the last-error quirks Windows shows. `FindFirstFileExW` is `FindFirstFileW` with the standard information level, a search by name, no filter and no flags; anything else is a logged stub. `tests/programs/files.c` and `find_ex.c` cover what is implemented; the harness runs every test from an empty directory on both sides.

Byte-range locks (`LockFileEx`, `UnlockFileEx`) live in nt and follow Windows' rules: an exclusive lock conflicts with any overlapping lock, a shared lock only with another handle's exclusive lock, and zero-length locks never conflict. Unlocking needs the exact range. Closing a handle releases its locks. Reads and writes are checked against them as on Windows (`tests/programs/locks.c`): a read fails with `ERROR_LOCK_VIOLATION` inside another handle's exclusive lock, a write also inside any shared lock, its own included, and a failed read leaves the file pointer alone. A lock request that may wait blocks until the next unlock or close of a locked file, then tries again. File times come from the host: creation (birth time where the host file system keeps one, otherwise modification), last access, last write; the change time reports the last write. `ReadFile` with an `OVERLAPPED` on a synchronous handle reads at its offset, and fails with `ERROR_HANDLE_EOF` at end of file, as documented.

`SetFileAttributesW` sets and clears `FILE_ATTRIBUTE_READONLY`, `CreateFileW` gives it to a file it creates or overwrites, and `SetFileTime` sets the last access and last write times of files and directories (`tests/programs/file_attributes.c`). On the host (ADR-026) a file is read-only when it has no write permission bit, so a file the host made read-only is read-only to the program too. Clearing the attribute gives write permission back to the file's owner only. A read-only directory carries the extended attribute `user.bathyal.read_only` instead, because it still takes new files, as on Windows. nt refuses to open a read-only file for writing, overwrite, replace or delete it, and to remove a read-only directory, so this holds even when the host user could.

A file opened with `FILE_FLAG_DELETE_ON_CLOSE` is deleted when its last handle closes (`tests/programs/delete_on_close.c`). Once the handle that asked has closed, the name cannot be opened, replaced or deleted (`STATUS_DELETE_PENDING`, error 5) until the others close too. nt deletes the file under the name it has by then, and only if the name still leads to the same file by the host's file number. A read-only file cannot be opened this way. nt also deletes these files when the program exits. The temporary and hidden attributes, which SQLite gives them, are ignored without a log line.

Limits: a file opened with delete-on-close stays if Ctrl+C, a closed terminal or another signal ends Bathyal ([#141](https://github.com/AbyssinianSystems/bathyal/issues/141)); overwriting a writable file with both delete-on-close and the read-only attribute is refused, which is a guess (no Windows capture); through a symbolic link made on the host, delete-on-close removes the link and not its target; a directory opened with it is a logged stub; listings still show a file that waits for its last handle; no share modes; files always report `FILE_ATTRIBUTE_ARCHIVE` and directories `FILE_ATTRIBUTE_DIRECTORY`, and clearing the archive attribute is ignored; setting any other attribute (hidden, system), a creation time, or a time outside the years 1677 to 2262 fails with a logged `STATUS_NOT_IMPLEMENTED`, and a time the host file system cannot hold (ext4 starts in 1901) fails with a logged host error; other attributes given to `CreateFileW` are logged and dropped; read-only on a directory fails on a file system without extended attributes; deleting or replacing a symbolic link looks at the attributes of its target; a write after `SetFileTime` through the same handle updates the last write time again (Windows is expected not to, no capture yet); no overlapped handles or `OVERLAPPED` events; a waiting lock request cannot time out or be cancelled; "." and ".." in a listing both report the listed directory's times, and a listing of the root of C: includes them, which a Windows drive root is said not to (no Windows capture yet, [#11](https://github.com/AbyssinianSystems/bathyal/issues/11)); no file mappings; no alternate data streams; a renamed handle keeps its old path for a later rename; case-insensitive lookup scans the directory on every miss.

## Drive C:

Until M7 brings a real C: prefix, the host working directory stands in for the root of drive C:, and the process starts with `C:\` as its current directory (in the process parameters, where kernel32 reads it). kernel32 turns every Win32 name into a full path, following Microsoft's documentation of path normalization, and then into an NT name, `\??\C:\...`. nt accepts only names on C:; `..` stops at the root. `GetTempPathW` returns `C:\`. Other drives, UNC names and device names are not implemented. A component that starts with `:` (SQLite's `:memory:` name, made full) is rejected as an invalid name, as on Windows.

`SetCurrentDirectoryW` checks that the directory exists and changes the path in the process parameters (`tests/programs/current_directory.c`). The host's working directory never moves, so drive C: stays where it is. Limits: Windows keeps the current directory open, so it cannot be removed or renamed there; Bathyal does not. A `\\?\` path is a logged stub.

On Linux every path resolves inside the working directory with `openat2(RESOLVE_IN_ROOT)` (ADR-019): a symbolic link whose target is absolute or climbs past the root stays on drive C:, as if the directory were `/`.

This keeps every test's files inside the empty directory the harness gives it, on both sides.

## C runtime

Guest msvcrt is written for what the test programs call, now including the SQLite shell (M3). The process heap is ntdll's (`guest/ntdll/src/heap.rs`): power-of-two size classes from 16 bytes to 32 KiB carved from 1 MiB chunks, larger blocks mapped on their own, one lock. Its handle is in the PEB before any DLL starts. kernel32's `HeapAlloc` family and msvcrt's `malloc` family use it. Other heaps (`HeapCreate`) are not implemented.

msvcrt's stdio (`guest/msvcrt/src/stdio.rs`) has a file descriptor table over kernel32 handles, with text-mode newline translation at the descriptor level, and `FILE` streams over it. `FILE` keeps msvcrt's documented `_iobuf` layout and flag values, and `_iob` has msvcrt's 20 entries: MinGW's static startup and stdio code sets and clears `_IOLOCKED` in `_flag` and indexes `_iob` itself. Each stream call holds that stream's lock, so threads can share a stream (`tests/programs/crt_threads.c`); opening streams and the `_onexit` table have locks of their own.

`printf` formatting (`guest/msvcrt/src/printf.rs`) covers the C conversions and Microsoft's size prefixes, and prints floating point as msvcrt does (`tests/programs/crt_printf.c`): 17 correctly rounded significant digits, then zeros; rounding half up from those digits; exponents of at least three digits; and msvcrt's `1.#INF`, `-1.#IND` (the x64 default NaN) and `1.#QNAN` forms, "rounded" like digits (`%.2f` of infinity is `1.#J`). MinGW programs built with its ANSI stdio (the default for `printf` here) format in MinGW's own code instead.

`_stat64` and `_wstat64` follow msvcrt (`tests/programs/crt_stat.c`): mode `0666` or `0444` with execute bits on directories and on `.exe`, `.com`, `.bat` and `.cmd` files, the drive number in `st_dev` and `st_rdev`, one link, and `ENOENT` for wildcards, an empty name, or a trailing separator other than a root.

Limits ([#12](https://github.com/AbyssinianSystems/bathyal/issues/12)): a descriptor used directly is not locked; at most 17 streams can be open besides `stdin`, `stdout` and `stderr`, after which `fopen` fails with `EMFILE`; the environment can be read but not changed; the ANSI code page is 1252 in `kernel32`, where a character it lacks is logged and fails, but ASCII only in `msvcrt`, as is the OEM code page everywhere (UTF-8 conversions are complete); `strftime`, `_localtime64`, `_fstat64`, `system`, `_popen`, the `_find` family, `strerror`, `signal`, `_unlink`, `_wmkdir`, `_fullpath`, `fgetws`, `fputws`, `setlocale` for any locale but "C", and the Unicode modes of `_setmode` log `STATUS_NOT_IMPLEMENTED`; `printf` caps float precision at 512; console control events are never delivered.

### Programs with their own C runtime

The official `sqlite3.exe` links Microsoft's C runtime statically and imports only `kernel32`. `tests/programs/sqlite_official.c` runs it unmodified on a query and the M3 workload's session ([#104](https://github.com/AbyssinianSystems/bathyal/issues/104)). `LoadLibraryExW` and named `GetModuleHandleExW` report a missing DLL and log it, and the runtime falls back to what `kernel32` exports. `tests/programs/sqlite_official_time.c` shows local time and file times (see Time zone). `tests/programs/sqlite_official_write.c` writes files with a mode and a time. `tests/programs/sqlite_official_args.c` gives it a database file and a statement as arguments, and `tests/programs/sqlite_official_typed.c` types at its prompt. `tests/programs/sqlite_official_shell.c` uses `.cd` and `.timer`, and `tests/programs/sqlite_official_missing.c` opens a database that does not exist. `GetModuleFileNameW` puts the executable in `C:\`, wherever the host file is. The functions it imports but has not called in a test are logged stubs in `guest/kernel32/src/stubs.rs`: among them date formats, locale names, pipes and child processes, and the console calls that typing at a prompt needs.

`LoadLibraryA` finds only `kernel32.dll` itself, and `GetProcAddress` only the functions it exports, by name, which is how SQLite's `.timer` finds `GetProcessTimes` (`tests/programs/process_times.c`). `FreeLibrary` is a logged stub that fails, even for that handle. `FormatMessageW` answers only the call SQLite makes: a system error's text in a buffer it allocates (`tests/programs/format_message.c`). The texts (`guest/kernel32/src/messages.rs`) are Bathyal's own wording, not Windows', so a program that prints one shows a different sentence; an error without a text is logged and fails with `ERROR_MR_MID_NOT_FOUND`.

Limits of `sqlite3.exe` in 0.1, each a logged stub: loading extensions with `.load` or `load_extension()` (`LoadLibraryW`); sending output to or reading from another program, as in `.once |more` (`CreatePipe`); and WAL journals and `PRAGMA mmap_size` (`CreateFileMappingW`).

## Windows (M5)

Guest user32 (`guest/user32`) keeps window classes, windows and per-thread message queues in-process, with no system calls of its own (ADR-016). Window procedures run on the calling thread: `SendMessageW` calls them directly, and `DispatchMessageW` calls them for posted messages. `GetMessageW` waits on the thread queue's event. `CreateWindowExW` sends `WM_NCCREATE`, `WM_CREATE` and, for a child, `WM_PARENTNOTIFY` to the parent; `DestroyWindow` sends `WM_DESTROY` parent first and `WM_NCDESTROY` children first. The built-in `Button` class handles push buttons: `BM_CLICK` sends a press and release to the button, and a release inside it sends the parent `WM_COMMAND` with `BN_CLICKED` (`tests/programs/window_basic.c`).

`TranslateMessage` posts `WM_CHAR` or `WM_SYSCHAR` for letters, digits, space, return, backspace, escape and tab with the US layout, and a new top-level window gets a posted `WM_DWMNCRENDERINGCHANGED`, as on Windows (`tests/programs/window_keys.c`).

Guest gdi32 (`guest/gdi32`) keeps GDI objects in-process too, in a table of 10,000 handles (Windows' default per-process quota): memory DCs, 32-bit uncompressed DIB sections and solid brushes, drawn in software. `FillRect` (user32) selects the brush and calls `PatBlt` with `PATCOPY`; `SetPixel` and `GetPixel` return `CLR_INVALID` outside the bitmap (`tests/programs/gdi_dib.c`).

`ShowWindow` (`SW_SHOW`) sends `WM_SHOWWINDOW` and marks the window and its visible children for painting. `UpdateWindow` sends `WM_PAINT` at once; otherwise `PeekMessageW` and `GetMessageW` return `WM_PAINT` after posted messages, input and `WM_QUIT`. `BeginPaint` returns a DC over a 32-bit DIB of the window's own size, validates the area and sends `WM_ERASEBKGND`. The cursor position is user32 state: `SetCursorPos` moves it, and `SendInput` turns left button presses and releases into input messages for the window under the cursor (frontmost visible top-level window, `WS_EX_TOPMOST` first, then its children). Retrieving a press on a child sends each ancestor `WM_PARENTNOTIFY` with the point in its client coordinates; a posted press does not (`tests/programs/window_visible.c`).

Shown top-level windows reach the screen through four Bathyal-private calls (ADR-023): `ShowWindow` creates a host window, every `EndPaint` composes the top-level window's surface with its visible children's and presents it, and `DestroyWindow` removes it. On Linux, `platform-linux` speaks Wayland itself (`platform-linux/src/wayland.rs`) when `WAYLAND_DISPLAY` is set; otherwise, as in CI, windows stay in memory. While a host window exists, `PeekMessageW` and `GetMessageW` poll host pointer input (`GetMessageW` every 10 ms): a move sets the cursor to the window's position plus the point, and a left button change goes through the `SendInput` path. The button paints a gray face and border, blue while pressed.

Limits: the compositor places windows, so Bathyal's window coordinates are its own. No keyboard input from the host, no cursor images, decorations or resizing, and the button has no text (no fonts). There is no screen DC, no mapping modes or clipping regions, no fonts or text, and no raster operation but `PATCOPY`. There are no timers, cross-thread `SendMessageW`, mouse capture, `WM_MOUSEMOVE`, activation or focus. `ShowWindow` handles only `SW_SHOW`. There is no keyboard state, so translation assumes no modifier is down and Caps Lock is off, and only the US layout exists. `GetClientRect`, `ClientToScreen` and hit testing are exact only for windows without a frame. `CW_USEDEFAULT` and menus log `STATUS_NOT_IMPLEMENTED`.

## Known limits

- `ntsync` is not used: neither WSL2's 6.6 kernel nor the CI runner has it, so it could not be tested. Waits use futexes (ADR-022).
- Guest pointers passed to system calls are copied through the platform (ADR-020): a bad one returns `STATUS_ACCESS_VIOLATION`, on both bitnesses. The exception is the data buffer of `NtWriteFile` to a file, which returns `STATUS_INVALID_USER_BUFFER` (`ERROR_INVALID_USER_BUFFER`, 1784), as the Windows capture of `bad_pointers` shows; a bad buffer for a standard stream write has no capture and still returns `STATUS_ACCESS_VIOLATION`. Outputs are written after the call acts, so a bad output pointer can fail a call that already took effect.
- Linux keeps 8 bits of an exit status, and so does WSL interop. The harness compares full 32-bit codes anyway: Windows codes come from `cmd.exe`'s `ERRORLEVEL`, Bathyal's from `bathyal --exit-code-file`. `tests/programs/exit_code.c` guards this.
- The console is the terminal Bathyal runs in. `tests/programs/console.c` and `sqlite_official_typed.c` compare typed input with a Windows pseudo console (`scripts/console-host.c`); what the screen shows is not compared. The terminal edits and echoes lines, so a program cannot turn that off (`SetConsoleMode` on the input logs it). The screen mode is kept but changes nothing, the cursor is always reported at the top left, `ReadFile` gives `?` for typed characters beyond ASCII (`ReadConsoleW` does not), and `CONIN$` and `CONOUT$` open only a standard stream that is a terminal. While a program waits for typing, its other threads wait at their next system call.
- `RtlNtStatusToDosError` is verified against Windows only for `ERROR_INVALID_HANDLE` (6) and `ERROR_INVALID_FUNCTION` (1), by `tests/programs/errors.c`.
