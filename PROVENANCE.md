# Provenance

Every file in this repository is listed here with its origin. Code ported from another project names the repository, path, commit and license. Original code is marked original.

No Microsoft code: nothing here is disassembled, decompiled or copied from Microsoft binaries or leaked source. Win32 types come from windows-rs metadata (the `windows-sys` crate, MIT or Apache-2.0).

## Third-party code

| Code | Used in | Source |
| --- | --- | --- |
| SQLite amalgamation 3.55.0 (`sqlite3.c`, `shell.c`) | tests/programs/sqlite.c (the M3 workload), compiled into a test program only | Public domain, https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip, SHA3-256 `d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214`. Not stored in this repository: `scripts/fetch-sqlite.sh` downloads and verifies it into `build/sqlite` |
| SQLite's command-line tools for Windows x64, 3.55.0 (`sqlite3.exe`) | tests/programs/sqlite_official.c, run as a test and never committed, linked or disassembled | SQLite is public domain; the build has Microsoft's C runtime linked in. https://www.sqlite.org/2026/sqlite-tools-win-x64-3550000.zip, SHA3-256 `44f171f4e6a60b71f07863c30047862cf0a0d0dc980e9db2c11bb14ed447d890`. Not stored in this repository: `scripts/fetch-sqlite-tools.sh` downloads and verifies it into `build/sqlite-tools` |
| Rust standard library, `compiler_builtins`, `libc`, `windows-sys`, `windows-link` | `bathyal` and the guest DLLs | MIT OR Apache-2.0 (parts of `compiler_builtins` Apache-2.0 WITH LLVM-exception). Versions, copyright holders and notices: `THIRD-PARTY.md` |

## Third-party references (facts, not code)

| Fact | Used in | Source |
| --- | --- | --- |
| Windows x64 system call argument registers (`r10`, `rdx`, `r8`, `r9`, stack from `rsp+0x28`) | guest/ntdll, platform-linux | Microsoft x64 calling convention documentation (shadow space); the `rcx` to `r10` move because `syscall` clobbers `rcx` (Intel SDM) |
| `RTL_USER_PROCESS_PARAMETERS` reserved slots hold StandardInput/Output/Error at `Reserved2[2..5]` | nt/src/process.rs, guest/kernel32 | Bathyal's own choice, from general public knowledge of the private layout; not checked against any source. Only Bathyal's own kernel32 reads it |
| `TEB.LastErrorValue` at offset 0x68 (first slot after `ProcessEnvironmentBlock`) | nt/src/process.rs, guest/kernel32 | General public knowledge of the private layout; not checked against any source. Only Bathyal's own kernel32 reads it. `NT_TIB.Self` at `gs:[0x30]` is confirmed by hello.exe on Windows |
| `WriteConsoleW` fails with error 1 when stdout is a pipe (files not yet tested) | guest/kernel32, nt/src/syscalls.rs | Observed on Windows 11 via tests/programs/hello.c |
| Bad-handle and zero-length behavior of `GetStdHandle`, `WriteFile`, `WriteConsoleW` | guest/kernel32, nt/src/syscalls.rs | Observed on Windows 11 via tests/programs/errors.c |
| `CRITICAL_SECTION` LockCount -1 when free, -2 when held; RecursionCount; OwningThread | guest/kernel32 | Observed on Windows 11 via tests/programs/critsec.c |
| C argument parsing rules (quotes, backslashes) used by `__getmainargs` | guest/msvcrt | Microsoft documentation, "Parsing C command-line arguments"; only argv[0] is tested so far |
| 64K allocation granularity, user address range 0x10000 to 0x7FFFFFFEFFFF; VirtualAlloc rejects copy-on-write protections | nt/src/vm.rs | Microsoft documentation (`SYSTEM_INFO`, memory protection constants) |
| Virtual memory region reporting, image page protections and Win32 error codes; the NTSTATUS behind each error is Bathyal's choice | nt/src/vm.rs, guest/ntdll | Observed on Windows 11 via tests/programs/vmem.c |
| x64 unwind data format, language handler and DISPATCHER_CONTEXT contract, RtlUnwindEx, C scope tables | guest/ntdll/src/seh.rs | Microsoft documentation, "x64 exception handling" |
| Exception codes, flags (including EXCEPTION_SOFTWARE_ORIGINATE on RaiseException on x64, and its absence under WoW64), parameters, reported addresses and CONTEXT flags (0x10001f on x64, 0x1003f under WoW64); dispatch order and the top-level filter's outcomes; x86 RtlUnwind returning to its caller and setting EXCEPTION_UNWINDING | nt/src/exception.rs, nt/src/exception32.rs, guest/ntdll, guest/kernel32 | Observed on Windows 11 via tests/programs/seh_vectored.c, seh_unhandled.c, seh_frame.c, as 64-bit and 32-bit builds |
| `RtlUnwindEx` handler calls and flags from a frame handler, a vectored handler and plain code, unwinding handlers not seeing EXCEPTION_SOFTWARE_ORIGINATE; 32-bit `RtlCaptureContext` describing the caller's frame | guest/ntdll/src/seh.rs, guest/ntdll/src/seh32.rs | Observed on Windows 11 via tests/programs/unwind.c, as 64-bit and 32-bit builds |
| Segment selector values 0x33, 0x2b, 0x53 reported in a CONTEXT; kernel32 exporting RtlRaiseException, RtlUnwindEx and __C_specific_handler | nt/src/exception.rs, guest/kernel32 | General public knowledge and windows-rs metadata (which lists them as kernel32 exports) |
| x86 exception model: the registration chain from fs:[0] ending in 0xFFFFFFFF, the EXCEPTION_ROUTINE contract and its dispositions, RtlUnwind calling and unlinking the frames above a target with EXCEPTION_UNWINDING, registration records checked against the TIB stack bounds | guest/ntdll/src/seh32.rs, tests/programs/seh_frame.c | General public knowledge of Win32 SEH (Matt Pietrek, "A Crash Course on the Depths of Win32 Structured Exception Handling", MSJ, January 1997) and the MinGW-w64 public `excpt.h`; no code copied |
| FSAVE and FXSAVE formats, and the full tag word computed from the abridged one | nt/src/exception32.rs | Intel 64 and IA-32 Architectures Software Developer's Manual, Vol. 1, x87 FPU and FXSAVE chapters |
| Segment selectors in a fault's CONTEXT (0x23 code and 0x53 FS under WoW64), DF clear while handlers run, the x87 full tag word, x87 error and data selectors reported as 0, and the initial x87 control word 0x27f on both bitnesses | nt/src/exception32.rs, guest/ntdll | Observed on Windows 11 via tests/programs/seh_context.c, as 64-bit and 32-bit builds |
| Thread exit codes from return and ExitThread, STILL_ACTIVE (259) while running, wait results (0, WAIT_TIMEOUT 258, WAIT_FAILED with error 6 on a closed handle), TlsGetValue clearing the last error, ExitProcess ending running threads | nt/src/syscalls.rs, guest/kernel32 | Observed on Windows 11 via tests/programs/threads.c |
| DLL_THREAD_ATTACH and DLL_THREAD_DETACH notifications; CRITICAL_SECTION LockCount with waiters (-2 minus 4 per waiter) | guest/ntdll/src/thread.rs, guest/kernel32 | Microsoft documentation (DllMain; debugger documentation on displaying a critical section) |
| Event, mutex and semaphore results: auto and manual reset, wait-any index and wait-all behavior, WAIT_ABANDONED (128) after the owner exits, errors 6 (wrong object type), 87, 288 (not owner), 298 (too many posts) | nt/src/objects.rs, nt/src/syscalls.rs, guest/ntdll, guest/kernel32 | Observed on Windows 11 via tests/programs/sync.c |
| File and directory results: CreateFileW dispositions and the last error each leaves (0, 80, 183), seek and size behavior, ERROR_NEGATIVE_SEEK, case-insensitive names, attributes 0x20 and 0x10, listing order with "." and "..", wildcard results, and errors 2, 3, 5, 18, 145, 183, 267 | nt/src/files.rs, guest/kernel32/src/files.rs, guest/ntdll | Observed on Windows 11 via tests/programs/files.c |
| TEB `ClientId` at 0x40, `ThreadLocalStoragePointer` at 0x58 | nt/src/abi.rs, guest/kernel32 | General public knowledge of the private layout; not checked against any source |
| PEB `ProcessHeap` at 0x30 (`Reserved4[1]`); `RTL_USER_PROCESS_PARAMETERS.CurrentDirectory` at 0x38 (`Reserved2[5]`) | nt/src/abi.rs, nt/src/process.rs, guest/ntdll, guest/kernel32 | General public knowledge of the private layout; not checked against any source. Only Bathyal's own DLLs read them |
| Win32 path normalization (full paths, `.` and `..`, `\\?\` names) and the `\??\` NT prefix | guest/kernel32/src/paths.rs, nt/src/files.rs | Microsoft documentation, "File path formats on Windows systems" and "Naming Files, Paths, and Namespaces" |
| Byte-range lock rules (shared and exclusive, exact-range unlock, release on close); `ReadFile` at end of file with and without an `OVERLAPPED` | nt/src/files.rs, guest/kernel32/src/files.rs | Microsoft documentation (`LockFileEx`, `UnlockFileEx`, `ReadFile`) |
| FILETIME epoch (1601) and its offset from 1970, 116444736000000000 | nt/src/system.rs, guest/kernel32/src/time.rs | Microsoft documentation (`FILETIME`) |
| PE export directory (names, ordinals, functions, forwarders), and the longest current directory (`MAX_PATH` less the NUL, trailing backslash included) | guest/kernel32/src/library.rs, guest/kernel32/src/paths.rs | Microsoft documentation ("PE Format", `SetCurrentDirectory`) |
| `SetCurrentDirectoryW` results: the directory kept as typed, errors 2, 3, 123, 206 and 267; `GetProcAddress` error 127; `FormatMessageW` texts ending in CR LF, the last error left alone, error 317 for an unknown number; `GetProcessTimes` of a null handle | guest/kernel32 | Observed on Windows 11 via tests/programs/current_directory.c, process_times.c and format_message.c |
| Civil date from a day count | guest/kernel32/src/time.rs | Howard Hinnant, "chrono-Compatible Low-Level Date Algorithms" (public domain); reimplemented, not copied |
| msvcrt `_iobuf` layout, `_flag` values, `_IOB_ENTRIES` (20); MinGW's `_IOLOCKED` (0x8000) handling of `_iob` streams | guest/msvcrt/src/stdio.rs | MinGW-w64 public headers (`stdio.h`, public domain) and the behavior of MinGW's static library as linked into the test programs; no code copied |
| printf format specification syntax, Microsoft size prefixes and `%p` form; C runtime function contracts | guest/msvcrt | C standard; Microsoft documentation, "Format specification syntax" |
| Byte-range locks against reads and writes (error 33; writes blocked by any shared lock, the writer's own included; failed reads leave the file pointer), and LockFileEx waiting until an unlock or close | nt/src/files.rs, nt/src/syscalls.rs | Observed on Windows 11 via tests/programs/locks.c |
| Whole lines from threads sharing one C runtime stream | guest/msvcrt/src/stdio.rs | Observed on Windows 11 via tests/programs/crt_threads.c; stream locks numbered from 16 (`_STREAM_LOCKS`) from general knowledge of MinGW-w64's runtime, not checked against any source |
| PEB `ImageBaseAddress` at 0x10 on x64 and 0x8 on x86 (`Reserved3[1]`) | nt/src/abi.rs, nt/src/process.rs, guest/ntdll/src/process32.rs, guest/kernel32 | General public knowledge of the private layout; not checked against any source. Only Bathyal's own kernel32 reads it |
| Window creation and destruction messages and their order, the `WS_EX_WINDOWEDGE` added for a framed window, duplicate class error 1410, class atoms from 0xC000, the `Button` class name, synchronous `BN_CLICKED` from `BM_CLICK` and from a posted click, no `WM_PARENTNOTIFY` for a posted button press | guest/user32 | Observed on Windows 11 via tests/programs/window_basic.c, as 64-bit and 32-bit builds; message and API contracts from Microsoft documentation |
| `TranslateMessage` results (nonzero for every key message), `WM_CHAR` and `WM_SYSCHAR` values and lParam for unshifted US keys, no character for F1, arrows or Shift, and the `WM_DWMNCRENDERINGCHANGED` posted to a new top-level window | guest/user32 | Observed on Windows 11 via tests/programs/window_keys.c, as 64-bit and 32-bit builds |
| `FillRect` excluding the right and bottom edges, `SetPixel` returning the color set and `CLR_INVALID` outside, `GetPixel` results, zeroed DIB section pixels stored as 0x00RRGGBB, `SelectObject` returning the stock bitmap, `DeleteObject` and `DeleteDC` results | guest/gdi32, guest/user32 | Observed on Windows 11 via tests/programs/gdi_dib.c, as 64-bit and 32-bit builds; the 10,000 GDI object quota from Microsoft documentation ("GDI Objects") |
| `GetSystemInfo` and `GetNativeSystemInfo` address ranges, architecture and processor type under WoW64 (highest address 0x7ffeffff and 0xfffeffff), and `NtQuerySystemInformation(SystemBasicInformation)` taking only the exact length (0x40, or 0x2c for 32-bit) and returning it either way | guest/kernel32/src/system.rs, guest/ntdll/src/wow64.rs, nt/src/system.rs | Observed on Windows 11 via tests/programs/sysinfo.c, as 64-bit and 32-bit builds |
| `WM_SHOWWINDOW` from `ShowWindow`, `WM_PAINT` from `UpdateWindow` with the whole client area in rcPaint, `SendInput` returning the events inserted, and a real button press on a child sending its parent `WM_PARENTNOTIFY` with the point in the parent's client coordinates before the button's `WM_COMMAND` | guest/user32 | Observed on Windows 11 via tests/programs/window_visible.c, as 64-bit and 32-bit builds |
| Wayland wire format, message layouts and opcodes of `wl_display`, `wl_registry`, `wl_callback`, `wl_compositor`, `wl_surface`, `wl_shm`, `wl_shm_pool`, `wl_buffer`, `wl_seat`, `wl_pointer`, `xdg_wm_base`, `xdg_surface`, `xdg_toplevel`; Linux input codes `BTN_LEFT`, `BTN_RIGHT`, `BTN_MIDDLE` | platform-linux/src/wayland.rs | Wayland protocol specifications `wayland.xml` (Wayland 1.22) and `xdg-shell.xml` (wayland-protocols 1.45), MIT license, read as documentation; no code copied. Input codes from the Linux UAPI header `input-event-codes.h` |
| msvcrt printf floating point: 17 significant digits then zeros, three-digit exponents, `1.#INF`, `-1.#IND`, `1.#QNAN` and their rounding | guest/msvcrt/src/printf.rs | Observed on Windows 11 via tests/programs/crt_printf.c |
| `_stat64` mode bits, execute bits by extension, drive numbers, link count, failures | guest/msvcrt/src/misc.rs | Observed on Windows 11 via tests/programs/crt_stat.c; `struct _stat64` layout from MinGW-w64's `sys/stat.h` (public domain), checked with offsetof |
| `STATUS_ACCESS_VIOLATION` from a system call given a bad buffer, and `ERROR_NOACCESS` (998) from kernel32 for it; `ERROR_INVALID_USER_BUFFER` (1784) for the data of a file write; the last error surviving printf | nt/src/guest.rs, nt/src/syscalls.rs, guest/ntdll, guest/msvcrt | Microsoft documentation ("Handling Exceptions" in kernel-mode driver documentation on probing user buffers; System Error Codes) and the Windows 11 capture of tests/programs/bad_pointers.c (64-bit and .32). `STATUS_INVALID_USER_BUFFER` as the NT status behind 1784 is inferred: kernel32 maps it to that code, and the capture shows only the Win32 code |
| SQLite shell output for the M3 workload, including CRLF in text mode and LF in box mode | tests/expected/sqlite.stdout | Observed on Windows 11 via tests/programs/sqlite.c |
| Code page 1252 from 0x80 to 0x9F, U+0191 converting to 0x83, `CT_CTYPE1` classes and `LCMapStringW` case mapping of its characters, `GetCPInfo` results, `MB_PRECOMPOSED` allowed with UTF-8 | guest/kernel32/src/text.rs, guest/kernel32/src/locale.rs | Observed on Windows 11 via tests/programs/codepage.c |
| `GetModuleFileNameW` cutting a path that does not fit, `GetConsoleMode` and `SetConsoleMode` on a pipe (error 6), missing modules (error 126) | guest/kernel32/src/startup.rs, guest/kernel32/src/system.rs | Observed on Windows 11 via tests/programs/startup.c |
| Fiber-local storage without fibers: callbacks at thread end and process exit with the value still set, and from `FlsFree` with it cleared | guest/ntdll/src/fls.rs, guest/kernel32/src/lib.rs | Observed on Windows 11 via tests/programs/fls.c |
| `GetFileInformationByHandle` on files, a directory and a pipe (attributes 0x80, no size or times), `GetCurrentDirectoryW` sizes | guest/kernel32/src/files.rs, guest/kernel32/src/paths.rs | Observed on Windows 11 via tests/programs/file_info.c |
| `FILE_FLAG_DELETE_ON_CLOSE`: when the file goes, error 5 while the last other handle is open, read-only files refused, renames followed | nt/src/files.rs, guest/kernel32/src/files.rs | Observed on Windows 11 via tests/programs/delete_on_close.c |
| `FindFirstFileW` and `FindFirstFileExW` listings and errors: 2 (no match, or the root of a drive), 3 (a missing directory or an empty name), 87 (a trailing separator, even after a missing directory or a file), 267 (inside a file) | guest/kernel32/src/files.rs | Observed on Windows 11 via tests/programs/find_ex.c |
| What the read-only attribute refuses and the errors it gives, and `SetFileTime` leaving null and zero times alone and needing `FILE_WRITE_ATTRIBUTES` | nt/src/files.rs, guest/kernel32/src/files.rs | Microsoft documentation (`SetFileAttributesW`, `SetFileTime`, `FILE_BASIC_INFORMATION`), Observed on Windows 11 via tests/programs/file_attributes.c |
| `FileTimeToSystemTime` range (everything below 2^63) | guest/kernel32/src/time.rs | Observed on Windows 11 via tests/programs/filetime.c |
| Which time zones `SystemTimeToTzSpecificLocalTime` refuses, and changes given as dates | guest/kernel32/src/time.rs | Observed on Windows 11 via tests/programs/timezone.c |
| Quoting arguments into a command line; its longest length (32767 with the NUL) | nt/src/process.rs | Microsoft documentation, "Parsing C++ command-line arguments" and `CreateProcessW`; checked on Windows 11 via tests/programs/args.c |
| Console modes and which are refused, typed lines and the end of input through `ReadConsoleW` and `ReadFile`, errors for the wrong kind of handle, `CONIN$` and `CONOUT$` | nt/src/syscalls.rs, nt/src/files.rs, guest/kernel32/src/console.rs | Observed on Windows 11 via tests/programs/console.c |
| `GetEnvironmentVariableW` results and errors, a too small buffer becoming empty, the order of the block, `GetTempPathW` following TMP | guest/kernel32/src/environment.rs, guest/kernel32/src/paths.rs | Observed on Windows 11 via tests/programs/environment.c |
| Position of `Environment` in the process parameters (0x80 on x64, 0x48 on x86) | nt/src/abi.rs | Directly after the fields windows-sys declares; not verified against Windows, and only Bathyal's own DLLs use it |
| `SLIST_HEADER` layouts | guest/kernel32/src/slist.rs | windows-rs metadata |
| Output of the official `sqlite3.exe` | tests/expected/sqlite_official.stdout | Observed on Windows 11 via tests/programs/sqlite_official.stdin |

## Files

| File | Origin |
| --- | --- |
| `.github/workflows/ci.yml` | Original |
| `.github/workflows/naming.yml` | Original |
| `rust-toolchain.toml` | Original |
| `.gitignore` | Original |
| `CLAUDE.md` | Original |
| `Cargo.lock` | Generated by Cargo |
| `Cargo.toml` | Original |
| `LICENSE` | GNU GPL version 3 text, Free Software Foundation (copied from /usr/share/common-licenses/GPL-3) |
| `PROVENANCE.md` | Original |
| `README.md` | Original |
| `docs/handoff.md` | Original, written by Rihoj; M1 note in handoff.md added with Claude Code |
| `docs/milestones.md` | Original, written by Rihoj |
| `docs/syscalls.md` | Original |
| `guest/.cargo/config.toml` | Original |
| `guest/Cargo.lock` | Generated by Cargo |
| `guest/Cargo.toml` | Original |
| `guest/kernel32/Cargo.toml` | Original |
| `guest/kernel32/src/lib.rs` | Original |
| `guest/ntdll/Cargo.toml` | Original |
| `guest/ntdll/src/lib.rs` | Original |
| `nt/Cargo.toml` | Original |
| `nt/src/abi.rs` | Original |
| `nt/src/handles.rs` | Original |
| `nt/src/lib.rs` | Original |
| `nt/src/loader.rs` | Original |
| `nt/src/pe.rs` | Original |
| `nt/src/process.rs` | Original |
| `nt/src/syscalls.rs` | Original |
| `platform-linux/Cargo.toml` | Original |
| `platform-linux/src/lib.rs` | Original |
| `platform-linux/src/wayland.rs` | Original, written from the Wayland protocol specifications (see the references table) |
| `platform-linux/src/clock.rs` | Original |
| `platform-linux/src/time_zone.rs` | Original, from RFC 9636 and POSIX |
| `guest/ntdll/src/clock.rs` | Original |
| `docs/adr/ADR-021-guest-clock-function.md` | Original |
| `tests/programs/clock.c` | Original |
| `tests/expected/clock.exitcode` | Captured on Windows 11 from tests/programs/clock.c (scripts/diff-run.sh --capture clock) |
| `tests/expected/clock.stdout` | Captured on Windows 11 from tests/programs/clock.c (scripts/diff-run.sh --capture clock) |
| `tests/expected/clock.meta` | Written with the capture of tests/programs/clock.c (scripts/diff-run.sh --capture) |
| `tests/expected/clock.32.exitcode` | Captured on Windows 11 from tests/programs/clock.c built for i686 (scripts/diff-run.sh --capture clock.32) |
| `tests/expected/clock.32.stdout` | Captured on Windows 11 from tests/programs/clock.c built for i686 (scripts/diff-run.sh --capture clock.32) |
| `tests/expected/clock.32.meta` | Written with the capture of tests/programs/clock.c built for i686 (scripts/diff-run.sh --capture clock.32) |
| `platform/Cargo.toml` | Original |
| `platform/src/lib.rs` | Original |
| `runner/Cargo.toml` | Original |
| `runner/src/main.rs` | Original |
| `scripts/build-tests.sh` | Original |
| `scripts/diff-run.sh` | Original |
| `scripts/test-inputs.sh` | Original |
| `scripts/check.sh` | Original |
| `scripts/check-naming.sh` | Original |
| `tests/expected/hello.exitcode` | Captured on Windows 11 from tests/programs/hello.c (scripts/diff-run.sh --capture) |
| `tests/expected/hello.meta` | Written with the capture of tests/programs/hello.c (scripts/diff-run.sh --capture) |
| `tests/expected/hello.stdout` | Captured on Windows 11 from tests/programs/hello.c (scripts/diff-run.sh --capture) |
| `tests/programs/hello.c` | Original |
| `nt/src/loader_tests.rs` | Original |
| `nt/src/test_support.rs` | Original |
| `tests/expected/errors.exitcode` | Captured on Windows 11 from tests/programs/errors.c (scripts/diff-run.sh --capture) |
| `tests/expected/errors.meta` | Written with the capture of tests/programs/errors.c (scripts/diff-run.sh --capture) |
| `tests/expected/errors.stdout` | Captured on Windows 11 from tests/programs/errors.c (scripts/diff-run.sh --capture) |
| `tests/expected/exit_code.exitcode` | Captured on Windows 11 from tests/programs/exit_code.c (scripts/diff-run.sh --capture) |
| `tests/expected/exit_code.meta` | Written with the capture of tests/programs/exit_code.c (scripts/diff-run.sh --capture) |
| `tests/expected/exit_code.stdout` | Captured on Windows 11 from tests/programs/exit_code.c (scripts/diff-run.sh --capture) |
| `tests/programs/errors.c` | Original |
| `tests/programs/exit_code.c` | Original |
| `tests/programs/hello_crt.c` | Original |
| `tests/expected/hello_crt.exitcode` | Captured on Windows 11 from tests/programs/hello_crt.c (scripts/diff-run.sh --capture) |
| `tests/expected/hello_crt.meta` | Written with the capture of tests/programs/hello_crt.c (scripts/diff-run.sh --capture) |
| `tests/expected/hello_crt.stdout` | Captured on Windows 11 from tests/programs/hello_crt.c (scripts/diff-run.sh --capture) |
| `guest/mem.rs` | Original |
| `guest/msvcrt/Cargo.toml` | Original |
| `guest/msvcrt/src/lib.rs` | Original |
| `guest/rt.rs` | Original |
| `tests/expected/critsec.exitcode` | Captured on Windows 11 from tests/programs/critsec.c (scripts/diff-run.sh --capture) |
| `tests/expected/critsec.meta` | Written with the capture of tests/programs/critsec.c (scripts/diff-run.sh --capture) |
| `tests/expected/critsec.stdout` | Captured on Windows 11 from tests/programs/critsec.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_basic.exitcode` | Captured on Windows 11 from tests/programs/crt_basic.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_basic.meta` | Written with the capture of tests/programs/crt_basic.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_basic.stdout` | Captured on Windows 11 from tests/programs/crt_basic.c (scripts/diff-run.sh --capture) |
| `tests/programs/critsec.c` | Original |
| `tests/programs/crt_basic.c` | Original |
| `nt/src/vm.rs` | Original |
| `tests/expected/vmem.exitcode` | Captured on Windows 11 from tests/programs/vmem.c (scripts/diff-run.sh --capture) |
| `tests/expected/vmem.meta` | Written with the capture of tests/programs/vmem.c (scripts/diff-run.sh --capture) |
| `tests/expected/vmem.stdout` | Captured on Windows 11 from tests/programs/vmem.c (scripts/diff-run.sh --capture) |
| `tests/programs/vmem.c` | Original |
| `guest/kernel32/build.rs` | Original |
| `guest/kernel32/forwards.def` | Original |
| `guest/msvcrt/build.rs` | Original |
| `guest/msvcrt/forwards.def` | Original |
| `guest/ntdll/src/seh.rs` | Original |
| `nt/src/exception.rs` | Original |
| `tests/expected/seh_frame.exitcode` | Captured on Windows 11 from tests/programs/seh_frame.c (scripts/diff-run.sh --capture) |
| `tests/expected/seh_frame.meta` | Written with the capture of tests/programs/seh_frame.c (scripts/diff-run.sh --capture) |
| `tests/expected/seh_frame.stdout` | Captured on Windows 11 from tests/programs/seh_frame.c (scripts/diff-run.sh --capture) |
| `tests/expected/seh_unhandled.exitcode` | Captured on Windows 11 from tests/programs/seh_unhandled.c (scripts/diff-run.sh --capture) |
| `tests/expected/seh_unhandled.meta` | Written with the capture of tests/programs/seh_unhandled.c (scripts/diff-run.sh --capture) |
| `tests/expected/seh_unhandled.stdout` | Captured on Windows 11 from tests/programs/seh_unhandled.c (scripts/diff-run.sh --capture) |
| `tests/expected/seh_vectored.exitcode` | Captured on Windows 11 from tests/programs/seh_vectored.c (scripts/diff-run.sh --capture) |
| `tests/expected/seh_vectored.meta` | Written with the capture of tests/programs/seh_vectored.c (scripts/diff-run.sh --capture) |
| `tests/expected/seh_vectored.stdout` | Captured on Windows 11 from tests/programs/seh_vectored.c (scripts/diff-run.sh --capture) |
| `tests/programs/seh_common.h` | Original |
| `tests/programs/seh_context.c` | Original |
| `tests/expected/seh_context.exitcode` | Captured on Windows 11 from tests/programs/seh_context.c (scripts/diff-run.sh --capture seh_context) |
| `tests/expected/seh_context.meta` | Written with the capture of tests/programs/seh_context.c (scripts/diff-run.sh --capture seh_context) |
| `tests/expected/seh_context.stdout` | Captured on Windows 11 from tests/programs/seh_context.c (scripts/diff-run.sh --capture seh_context) |
| `tests/expected/seh_context.32.exitcode` | Captured on Windows 11 from tests/programs/seh_context.c built for i686 (scripts/diff-run.sh --capture seh_context.32) |
| `tests/expected/seh_context.32.meta` | Written with the capture of tests/programs/seh_context.c built for i686 (scripts/diff-run.sh --capture seh_context.32) |
| `tests/expected/seh_context.32.stdout` | Captured on Windows 11 from tests/programs/seh_context.c built for i686 (scripts/diff-run.sh --capture seh_context.32) |
| `tests/programs/seh_frame.c` | Original |
| `tests/programs/seh_unhandled.c` | Original |
| `tests/programs/seh_vectored.c` | Original |
| `nt/src/sync.rs` | Original |
| `nt/src/thread.rs` | Original |
| `guest/ntdll/src/thread.rs` | Original |
| `tests/programs/threads.c` | Original |
| `tests/expected/threads.exitcode` | Captured on Windows 11 from tests/programs/threads.c (scripts/diff-run.sh --capture) |
| `tests/expected/threads.meta` | Written with the capture of tests/programs/threads.c (scripts/diff-run.sh --capture) |
| `tests/expected/threads.stdout` | Captured on Windows 11 from tests/programs/threads.c (scripts/diff-run.sh --capture) |
| `nt/src/objects.rs` | Original |
| `nt/src/waits.rs` | Original |
| `nt/src/display.rs` | Original |
| `tests/programs/sync.c` | Original |
| `tests/programs/waiters.c` | Original |
| `tests/expected/waiters.exitcode` | Captured on Windows 11 from tests/programs/waiters.c (scripts/diff-run.sh --capture) |
| `tests/expected/waiters.meta` | Written with the capture of tests/programs/waiters.c (scripts/diff-run.sh --capture) |
| `tests/expected/waiters.stdout` | Captured on Windows 11 from tests/programs/waiters.c (scripts/diff-run.sh --capture) |
| `tests/expected/sync.exitcode` | Captured on Windows 11 from tests/programs/sync.c (scripts/diff-run.sh --capture) |
| `tests/expected/sync.meta` | Written with the capture of tests/programs/sync.c (scripts/diff-run.sh --capture) |
| `tests/expected/sync.stdout` | Captured on Windows 11 from tests/programs/sync.c (scripts/diff-run.sh --capture) |
| `nt/src/files.rs` | Original |
| `guest/kernel32/src/files.rs` | Original |
| `tests/programs/files.c` | Original |
| `tests/expected/files.exitcode` | Captured on Windows 11 from tests/programs/files.c (scripts/diff-run.sh --capture) |
| `tests/expected/files.meta` | Written with the capture of tests/programs/files.c (scripts/diff-run.sh --capture) |
| `tests/expected/files.stdout` | Captured on Windows 11 from tests/programs/files.c (scripts/diff-run.sh --capture) |
| `nt/src/system.rs` | Original |
| `guest/ntdll/src/heap.rs` | Original |
| `guest/kernel32/src/heap.rs` | Original |
| `guest/kernel32/src/paths.rs` | Original |
| `guest/kernel32/src/system.rs` | Original |
| `guest/kernel32/src/text.rs` | Original |
| `guest/kernel32/src/time.rs` | Original |
| `guest/msvcrt/src/heap.rs` | Original |
| `guest/msvcrt/src/misc.rs` | Original |
| `guest/msvcrt/src/printf.rs` | Original |
| `guest/msvcrt/src/stdio.rs` | Original |
| `guest/msvcrt/src/string.rs` | Original |
| `scripts/fetch-sqlite.sh` | Original |
| `tests/programs/sqlite.c` | Original (it includes SQLite's `shell.c`; see Third-party code) |
| `tests/programs/sqlite.stdin` | Original |
| `tests/expected/sqlite.exitcode` | Captured on Windows 11 from tests/programs/sqlite.c (scripts/diff-run.sh --capture) |
| `tests/expected/sqlite.meta` | Written with the capture of tests/programs/sqlite.c (scripts/diff-run.sh --capture) |
| `tests/expected/sqlite.stdout` | Captured on Windows 11 from tests/programs/sqlite.c (scripts/diff-run.sh --capture) |
| `tests/programs/locks.c` | Original |
| `tests/expected/locks.exitcode` | Captured on Windows 11 from tests/programs/locks.c (scripts/diff-run.sh --capture) |
| `tests/expected/locks.meta` | Written with the capture of tests/programs/locks.c (scripts/diff-run.sh --capture) |
| `tests/expected/locks.stdout` | Captured on Windows 11 from tests/programs/locks.c (scripts/diff-run.sh --capture) |
| `tests/programs/crt_threads.c` | Original |
| `tests/expected/crt_threads.exitcode` | Captured on Windows 11 from tests/programs/crt_threads.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_threads.meta` | Written with the capture of tests/programs/crt_threads.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_threads.stdout` | Captured on Windows 11 from tests/programs/crt_threads.c (scripts/diff-run.sh --capture) |
| `tests/programs/crt_printf.c` | Original |
| `tests/expected/crt_printf.exitcode` | Captured on Windows 11 from tests/programs/crt_printf.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_printf.meta` | Written with the capture of tests/programs/crt_printf.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_printf.stdout` | Captured on Windows 11 from tests/programs/crt_printf.c (scripts/diff-run.sh --capture) |
| `tests/programs/crt_stat.c` | Original |
| `tests/expected/crt_stat.exitcode` | Captured on Windows 11 from tests/programs/crt_stat.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_stat.meta` | Written with the capture of tests/programs/crt_stat.c (scripts/diff-run.sh --capture) |
| `tests/expected/crt_stat.stdout` | Captured on Windows 11 from tests/programs/crt_stat.c (scripts/diff-run.sh --capture) |
| `docs/wow64.md` | Original |
| `guest/ntdll/src/wow64.rs` | Original |
| `guest/ntdll/src/process32.rs` | Original |
| `guest/ntdll/src/seh32.rs` | Original |
| `guest/ntdll/src/vectored.rs` | Original |
| `nt/src/exception32.rs` | Original |
| `nt/src/wow64_stub.rs` | Original |
| `guest/kernel32/forwards-x86.def` | Original |
| `tests/expected/hello.32.exitcode` | Captured on Windows 11 from tests/programs/hello.c built for i686 (scripts/diff-run.sh --capture hello.32) |
| `tests/expected/hello.32.meta` | Written with the capture of tests/programs/hello.c built for i686 (scripts/diff-run.sh --capture hello.32) |
| `tests/expected/hello.32.stdout` | Captured on Windows 11 from tests/programs/hello.c built for i686 (scripts/diff-run.sh --capture hello.32) |
| `tests/expected/hello_crt.32.exitcode` | Captured on Windows 11 from tests/programs/hello_crt.c built for i686 (scripts/diff-run.sh --capture hello_crt.32) |
| `tests/expected/hello_crt.32.meta` | Written with the capture of tests/programs/hello_crt.c built for i686 (scripts/diff-run.sh --capture hello_crt.32) |
| `tests/expected/hello_crt.32.stdout` | Captured on Windows 11 from tests/programs/hello_crt.c built for i686 (scripts/diff-run.sh --capture hello_crt.32) |
| `tests/expected/critsec.32.exitcode` | Captured on Windows 11 from tests/programs/critsec.c built for i686 (scripts/diff-run.sh --capture critsec.32) |
| `tests/expected/critsec.32.meta` | Written with the capture of tests/programs/critsec.c built for i686 (scripts/diff-run.sh --capture critsec.32) |
| `tests/expected/critsec.32.stdout` | Captured on Windows 11 from tests/programs/critsec.c built for i686 (scripts/diff-run.sh --capture critsec.32) |
| `tests/expected/crt_basic.32.exitcode` | Captured on Windows 11 from tests/programs/crt_basic.c built for i686 (scripts/diff-run.sh --capture crt_basic.32) |
| `tests/expected/crt_basic.32.meta` | Written with the capture of tests/programs/crt_basic.c built for i686 (scripts/diff-run.sh --capture crt_basic.32) |
| `tests/expected/crt_basic.32.stdout` | Captured on Windows 11 from tests/programs/crt_basic.c built for i686 (scripts/diff-run.sh --capture crt_basic.32) |
| `tests/expected/crt_printf.32.exitcode` | Captured on Windows 11 from tests/programs/crt_printf.c built for i686 (scripts/diff-run.sh --capture crt_printf.32) |
| `tests/expected/crt_printf.32.meta` | Written with the capture of tests/programs/crt_printf.c built for i686 (scripts/diff-run.sh --capture crt_printf.32) |
| `tests/expected/crt_printf.32.stdout` | Captured on Windows 11 from tests/programs/crt_printf.c built for i686 (scripts/diff-run.sh --capture crt_printf.32) |
| `tests/expected/crt_stat.32.exitcode` | Captured on Windows 11 from tests/programs/crt_stat.c built for i686 (scripts/diff-run.sh --capture crt_stat.32) |
| `tests/expected/crt_stat.32.meta` | Written with the capture of tests/programs/crt_stat.c built for i686 (scripts/diff-run.sh --capture crt_stat.32) |
| `tests/expected/crt_stat.32.stdout` | Captured on Windows 11 from tests/programs/crt_stat.c built for i686 (scripts/diff-run.sh --capture crt_stat.32) |
| `tests/expected/crt_threads.32.exitcode` | Captured on Windows 11 from tests/programs/crt_threads.c built for i686 (scripts/diff-run.sh --capture crt_threads.32) |
| `tests/expected/crt_threads.32.meta` | Written with the capture of tests/programs/crt_threads.c built for i686 (scripts/diff-run.sh --capture crt_threads.32) |
| `tests/expected/crt_threads.32.stdout` | Captured on Windows 11 from tests/programs/crt_threads.c built for i686 (scripts/diff-run.sh --capture crt_threads.32) |
| `tests/expected/errors.32.exitcode` | Captured on Windows 11 from tests/programs/errors.c built for i686 (scripts/diff-run.sh --capture errors.32) |
| `tests/expected/errors.32.meta` | Written with the capture of tests/programs/errors.c built for i686 (scripts/diff-run.sh --capture errors.32) |
| `tests/expected/errors.32.stdout` | Captured on Windows 11 from tests/programs/errors.c built for i686 (scripts/diff-run.sh --capture errors.32) |
| `tests/expected/exit_code.32.exitcode` | Captured on Windows 11 from tests/programs/exit_code.c built for i686 (scripts/diff-run.sh --capture exit_code.32) |
| `tests/expected/exit_code.32.meta` | Written with the capture of tests/programs/exit_code.c built for i686 (scripts/diff-run.sh --capture exit_code.32) |
| `tests/expected/exit_code.32.stdout` | Captured on Windows 11 from tests/programs/exit_code.c built for i686 (scripts/diff-run.sh --capture exit_code.32) |
| `tests/expected/files.32.exitcode` | Captured on Windows 11 from tests/programs/files.c built for i686 (scripts/diff-run.sh --capture files.32) |
| `tests/expected/files.32.meta` | Written with the capture of tests/programs/files.c built for i686 (scripts/diff-run.sh --capture files.32) |
| `tests/expected/files.32.stdout` | Captured on Windows 11 from tests/programs/files.c built for i686 (scripts/diff-run.sh --capture files.32) |
| `tests/expected/locks.32.exitcode` | Captured on Windows 11 from tests/programs/locks.c built for i686 (scripts/diff-run.sh --capture locks.32) |
| `tests/expected/locks.32.meta` | Written with the capture of tests/programs/locks.c built for i686 (scripts/diff-run.sh --capture locks.32) |
| `tests/expected/locks.32.stdout` | Captured on Windows 11 from tests/programs/locks.c built for i686 (scripts/diff-run.sh --capture locks.32) |
| `tests/expected/seh_frame.32.exitcode` | Captured on Windows 11 from tests/programs/seh_frame.c built for i686 (scripts/diff-run.sh --capture seh_frame.32) |
| `tests/expected/seh_frame.32.meta` | Written with the capture of tests/programs/seh_frame.c built for i686 (scripts/diff-run.sh --capture seh_frame.32) |
| `tests/expected/seh_frame.32.stdout` | Captured on Windows 11 from tests/programs/seh_frame.c built for i686 (scripts/diff-run.sh --capture seh_frame.32) |
| `tests/expected/seh_unhandled.32.exitcode` | Captured on Windows 11 from tests/programs/seh_unhandled.c built for i686 (scripts/diff-run.sh --capture seh_unhandled.32) |
| `tests/expected/seh_unhandled.32.meta` | Written with the capture of tests/programs/seh_unhandled.c built for i686 (scripts/diff-run.sh --capture seh_unhandled.32) |
| `tests/expected/seh_unhandled.32.stdout` | Captured on Windows 11 from tests/programs/seh_unhandled.c built for i686 (scripts/diff-run.sh --capture seh_unhandled.32) |
| `tests/expected/seh_vectored.32.exitcode` | Captured on Windows 11 from tests/programs/seh_vectored.c built for i686 (scripts/diff-run.sh --capture seh_vectored.32) |
| `tests/expected/seh_vectored.32.meta` | Written with the capture of tests/programs/seh_vectored.c built for i686 (scripts/diff-run.sh --capture seh_vectored.32) |
| `tests/expected/seh_vectored.32.stdout` | Captured on Windows 11 from tests/programs/seh_vectored.c built for i686 (scripts/diff-run.sh --capture seh_vectored.32) |
| `tests/expected/sync.32.exitcode` | Captured on Windows 11 from tests/programs/sync.c built for i686 (scripts/diff-run.sh --capture sync.32) |
| `tests/expected/sync.32.meta` | Written with the capture of tests/programs/sync.c built for i686 (scripts/diff-run.sh --capture sync.32) |
| `tests/expected/sync.32.stdout` | Captured on Windows 11 from tests/programs/sync.c built for i686 (scripts/diff-run.sh --capture sync.32) |
| `tests/expected/waiters.32.exitcode` | Captured on Windows 11 from tests/programs/waiters.c built for i686 (scripts/diff-run.sh --capture waiters.32) |
| `tests/expected/waiters.32.meta` | Written with the capture of tests/programs/waiters.c built for i686 (scripts/diff-run.sh --capture waiters.32) |
| `tests/expected/waiters.32.stdout` | Captured on Windows 11 from tests/programs/waiters.c built for i686 (scripts/diff-run.sh --capture waiters.32) |
| `tests/expected/threads.32.exitcode` | Captured on Windows 11 from tests/programs/threads.c built for i686 (scripts/diff-run.sh --capture threads.32) |
| `tests/expected/threads.32.meta` | Written with the capture of tests/programs/threads.c built for i686 (scripts/diff-run.sh --capture threads.32) |
| `tests/expected/threads.32.stdout` | Captured on Windows 11 from tests/programs/threads.c built for i686 (scripts/diff-run.sh --capture threads.32) |
| `tests/expected/vmem.32.exitcode` | Captured on Windows 11 from tests/programs/vmem.c built for i686 (scripts/diff-run.sh --capture vmem.32) |
| `tests/expected/vmem.32.meta` | Written with the capture of tests/programs/vmem.c built for i686 (scripts/diff-run.sh --capture vmem.32) |
| `tests/expected/vmem.32.stdout` | Captured on Windows 11 from tests/programs/vmem.c built for i686 (scripts/diff-run.sh --capture vmem.32) |
| `tests/expected/sqlite.32.exitcode` | Captured on Windows 11 from tests/programs/sqlite.c built for i686 (scripts/diff-run.sh --capture sqlite.32) |
| `tests/expected/sqlite.32.meta` | Written with the capture of tests/programs/sqlite.c built for i686 (scripts/diff-run.sh --capture sqlite.32) |
| `tests/expected/sqlite.32.stdout` | Captured on Windows 11 from tests/programs/sqlite.c built for i686 (scripts/diff-run.sh --capture sqlite.32) |
| `docs/adr/ADR-001-record-architecture-decisions.md` | Original |
| `docs/adr/ADR-002-platform-trait-boundary.md` | Original |
| `docs/adr/ADR-003-existing-linux-kernel-features-only.md` | Original |
| `docs/adr/ADR-004-syscall-with-syscall-user-dispatch.md` | Original |
| `docs/adr/ADR-005-windows-is-the-test-oracle.md` | Original |
| `docs/adr/ADR-006-no-microsoft-code-and-provenance.md` | Original |
| `docs/adr/ADR-007-windows-rs-metadata-and-no-std-core.md` | Original |
| `docs/adr/ADR-008-direct3d-via-dxvk-and-vkd3d-proton.md` | Original |
| `docs/adr/ADR-009-futex-waits-instead-of-ntsync.md` | Original |
| `docs/adr/ADR-010-wow64-in-one-process.md` | Original |
| `docs/adr/ADR-011-wow64-far-call-syscall-stub.md` | Original |
| `docs/adr/ADR-012-strict-import-loading.md` | Original |
| `docs/adr/ADR-013-guest-environment-block.md` | Original |
| `docs/adr/ADR-014-msvcrt-in-rust.md` | Original |
| `docs/adr/ADR-015-drive-c-is-the-working-directory.md` | Original |
| `docs/adr/README.md` | Original |
| `docs/adr/_template.md` | Original |
| `docs/adr/ADR-016-window-state-in-guest-user32.md` | Original |
| `docs/adr/ADR-017-guest-dll-exception.md` | Original |
| `docs/adr/ADR-018-gpl3-compatible-sources-and-checked-provenance.md` | Original |
| `docs/adr/ADR-022-waits-queue-on-their-objects.md` | Original |
| `docs/adr/ADR-023-wayland-display-wire-protocol.md` | Original |
| `docs/adr/ADR-024-record-decisions-that-are-expensive-to-undo.md` | Original |
| `LICENSES/AdditionRef-Bathyal-guest-exception.txt` | Original (a GPL-3.0 section 7 additional permission written for Bathyal) |
| `guest/user32/Cargo.toml` | Original |
| `guest/user32/src/lib.rs` | Original |
| `guest/user32/src/button.rs` | Original |
| `tests/programs/window_basic.c` | Original |
| `tests/expected/window_basic.exitcode` | Captured on Windows 11 from tests/programs/window_basic.c (scripts/diff-run.sh --capture window_basic) |
| `tests/expected/window_basic.meta` | Written with the capture of tests/programs/window_basic.c (scripts/diff-run.sh --capture window_basic) |
| `tests/expected/window_basic.stdout` | Captured on Windows 11 from tests/programs/window_basic.c (scripts/diff-run.sh --capture window_basic) |
| `tests/expected/window_basic.32.exitcode` | Captured on Windows 11 from tests/programs/window_basic.c built for i686 (scripts/diff-run.sh --capture window_basic.32) |
| `tests/expected/window_basic.32.meta` | Written with the capture of tests/programs/window_basic.c built for i686 (scripts/diff-run.sh --capture window_basic.32) |
| `tests/expected/window_basic.32.stdout` | Captured on Windows 11 from tests/programs/window_basic.c built for i686 (scripts/diff-run.sh --capture window_basic.32) |
| `.github/dependabot.yml` | Original |
| `SECURITY.md` | Original |
| `docs/security.md` | Original |
| `docs/adr/ADR-019-drive-c-resolved-in-root.md` | Original |
| `docs/adr/ADR-020-guest-memory-through-the-platform.md` | Original |
| `nt/src/guest.rs` | Original |
| `tests/expected/bad_pointers.32.exitcode` | Captured on Windows 11 from tests/programs/bad_pointers.c built for i686 (scripts/diff-run.sh --capture bad_pointers.32) |
| `tests/expected/bad_pointers.32.meta` | Written with the capture of tests/programs/bad_pointers.c built for i686 (scripts/diff-run.sh --capture bad_pointers.32) |
| `tests/expected/bad_pointers.32.stdout` | Captured on Windows 11 from tests/programs/bad_pointers.c built for i686 (scripts/diff-run.sh --capture bad_pointers.32) |
| `tests/expected/bad_pointers.exitcode` | Captured on Windows 11 from tests/programs/bad_pointers.c (scripts/diff-run.sh --capture) |
| `tests/expected/bad_pointers.meta` | Written with the capture of tests/programs/bad_pointers.c (scripts/diff-run.sh --capture) |
| `tests/expected/bad_pointers.stdout` | Captured on Windows 11 from tests/programs/bad_pointers.c (scripts/diff-run.sh --capture) |
| `tests/programs/bad_pointers.c` | Original |
| `tests/programs/window_keys.c` | Original |
| `tests/expected/window_keys.exitcode` | Captured on Windows 11 from tests/programs/window_keys.c (scripts/diff-run.sh --capture window_keys) |
| `tests/expected/window_keys.meta` | Written with the capture of tests/programs/window_keys.c (scripts/diff-run.sh --capture window_keys) |
| `tests/expected/window_keys.stdout` | Captured on Windows 11 from tests/programs/window_keys.c (scripts/diff-run.sh --capture window_keys) |
| `tests/expected/window_keys.32.exitcode` | Captured on Windows 11 from tests/programs/window_keys.c built for i686 (scripts/diff-run.sh --capture window_keys.32) |
| `tests/expected/window_keys.32.meta` | Written with the capture of tests/programs/window_keys.c built for i686 (scripts/diff-run.sh --capture window_keys.32) |
| `tests/expected/window_keys.32.stdout` | Captured on Windows 11 from tests/programs/window_keys.c built for i686 (scripts/diff-run.sh --capture window_keys.32) |
| `scripts/check-licensing.sh` | Original |
| `deny.toml` | Original |
| `scripts/check-guest-links.sh` | Original |
| `scripts/check-relocatable.sh` | Original |
| `scripts/link-with-map.sh` | Original |
| `THIRD-PARTY.md` | Original |
| `scripts/check-third-party.sh` | Original |
| `LICENSES/Apache-2.0.txt` | Apache License 2.0 text, Apache Software Foundation (copied from the Rust 1.89.0 toolchain, `share/doc/rust/licenses`) |
| `LICENSES/LLVM-exception.txt` | LLVM Exception text, LLVM Project (copied from the Rust 1.89.0 toolchain, `share/doc/rust/licenses`) |
| `LICENSES/MIT.txt` | MIT License text (copied from the Rust 1.89.0 toolchain, `share/doc/rust/licenses`) |
| `scripts/mingw-packages.txt` | Original |
| `.github/dependabot.yml` | Original |
| `scripts/check-toolchain-age.sh` | Original |
| `.github/workflows/toolchain-age.yml` | Original |
| `.github/pull_request_template.md` | Original |
| `.github/ISSUE_TEMPLATE/bug.yml` | Original |
| `.github/ISSUE_TEMPLATE/config.yml` | Original |
| `.github/ISSUE_TEMPLATE/task.yml` | Original |
| `tests/programs/vmem_wrap.c` | Original |
| `tests/expected/vmem_wrap.exitcode` | Captured on Windows 11 from tests/programs/vmem_wrap.c (scripts/diff-run.sh --capture vmem_wrap) |
| `tests/expected/vmem_wrap.stdout` | Captured on Windows 11 from tests/programs/vmem_wrap.c (scripts/diff-run.sh --capture vmem_wrap) |
| `tests/expected/vmem_wrap.32.exitcode` | Captured on Windows 11 from tests/programs/vmem_wrap.c built for i686 (scripts/diff-run.sh --capture vmem_wrap.32) |
| `tests/expected/vmem_wrap.32.stdout` | Captured on Windows 11 from tests/programs/vmem_wrap.c built for i686 (scripts/diff-run.sh --capture vmem_wrap.32) |
| `tests/expected/vmem_wrap.meta` | Captured on Windows 11 from tests/programs/vmem_wrap.c (scripts/diff-run.sh --capture vmem_wrap) |
| `tests/expected/vmem_wrap.32.meta` | Captured on Windows 11 from tests/programs/vmem_wrap.c built for i686 (scripts/diff-run.sh --capture vmem_wrap.32) |
| `tests/programs/gdi_dib.c` | Original |
| `tests/expected/gdi_dib.exitcode` | Captured on Windows 11 from tests/programs/gdi_dib.c (scripts/diff-run.sh --capture gdi_dib) |
| `tests/expected/gdi_dib.meta` | Written with the capture of tests/programs/gdi_dib.c (scripts/diff-run.sh --capture gdi_dib) |
| `tests/expected/gdi_dib.stdout` | Captured on Windows 11 from tests/programs/gdi_dib.c (scripts/diff-run.sh --capture gdi_dib) |
| `tests/expected/gdi_dib.32.exitcode` | Captured on Windows 11 from tests/programs/gdi_dib.c built for i686 (scripts/diff-run.sh --capture gdi_dib.32) |
| `tests/expected/gdi_dib.32.meta` | Written with the capture of tests/programs/gdi_dib.c built for i686 (scripts/diff-run.sh --capture gdi_dib.32) |
| `tests/expected/gdi_dib.32.stdout` | Captured on Windows 11 from tests/programs/gdi_dib.c built for i686 (scripts/diff-run.sh --capture gdi_dib.32) |
| `guest/lock.rs` | Original |
| `guest/gdi32/Cargo.toml` | Original |
| `guest/gdi32/src/lib.rs` | Original |
| `tests/programs/sysinfo.c` | Original |
| `tests/expected/sysinfo.exitcode` | Captured on Windows 11 from tests/programs/sysinfo.c (scripts/diff-run.sh --capture sysinfo) |
| `tests/expected/sysinfo.stdout` | Captured on Windows 11 from tests/programs/sysinfo.c (scripts/diff-run.sh --capture sysinfo) |
| `tests/expected/sysinfo.meta` | Written with the capture of tests/programs/sysinfo.c (scripts/diff-run.sh --capture sysinfo) |
| `tests/expected/sysinfo.32.exitcode` | Captured on Windows 11 from tests/programs/sysinfo.c built for i686 (scripts/diff-run.sh --capture sysinfo.32) |
| `tests/expected/sysinfo.32.stdout` | Captured on Windows 11 from tests/programs/sysinfo.c built for i686 (scripts/diff-run.sh --capture sysinfo.32) |
| `tests/expected/sysinfo.32.meta` | Written with the capture of tests/programs/sysinfo.c built for i686 (scripts/diff-run.sh --capture sysinfo.32) |
| `tests/programs/window_visible.c` | Original |
| `tests/expected/window_visible.exitcode` | Captured on Windows 11 from tests/programs/window_visible.c (scripts/diff-run.sh --capture window_visible) |
| `tests/expected/window_visible.meta` | Written with the capture of tests/programs/window_visible.c (scripts/diff-run.sh --capture window_visible) |
| `tests/expected/window_visible.stdout` | Captured on Windows 11 from tests/programs/window_visible.c (scripts/diff-run.sh --capture window_visible) |
| `tests/expected/window_visible.32.exitcode` | Captured on Windows 11 from tests/programs/window_visible.c built for i686 (scripts/diff-run.sh --capture window_visible.32) |
| `tests/expected/window_visible.32.meta` | Written with the capture of tests/programs/window_visible.c built for i686 (scripts/diff-run.sh --capture window_visible.32) |
| `tests/expected/window_visible.32.stdout` | Captured on Windows 11 from tests/programs/window_visible.c built for i686 (scripts/diff-run.sh --capture window_visible.32) |
| `guest/kernel32/src/locale.rs` | Original |
| `guest/kernel32/src/slist.rs` | Original |
| `guest/kernel32/src/startup.rs` | Original |
| `guest/kernel32/src/stubs.rs` | Original |
| `guest/kernel32/src/library.rs` | Original |
| `guest/kernel32/src/messages.rs` | Original, the message texts included: Bathyal's own wording, not copied from or checked against Windows' |
| `guest/ntdll/src/fls.rs` | Original |
| `scripts/fetch-sqlite-tools.sh` | Original |
| `tests/programs/codepage.c` | Original |
| `tests/programs/fls.c` | Original |
| `tests/programs/startup.c` | Original |
| `tests/programs/sqlite_official.c` | Original |
| `tests/programs/sqlite_official.stdin` | Original |
| `tests/expected/codepage.exitcode` | Captured on Windows 11 from tests/programs/codepage.c |
| `tests/expected/codepage.meta` | Written with the capture of tests/programs/codepage.c |
| `tests/expected/codepage.stdout` | Captured on Windows 11 from tests/programs/codepage.c |
| `tests/expected/codepage.32.exitcode` | Captured on Windows 11 from tests/programs/codepage.c built for i686 |
| `tests/expected/codepage.32.meta` | Written with the capture of tests/programs/codepage.c built for i686 |
| `tests/expected/codepage.32.stdout` | Captured on Windows 11 from tests/programs/codepage.c built for i686 |
| `tests/expected/fls.exitcode` | Captured on Windows 11 from tests/programs/fls.c |
| `tests/expected/fls.meta` | Written with the capture of tests/programs/fls.c |
| `tests/expected/fls.stdout` | Captured on Windows 11 from tests/programs/fls.c |
| `tests/expected/fls.32.exitcode` | Captured on Windows 11 from tests/programs/fls.c built for i686 |
| `tests/expected/fls.32.meta` | Written with the capture of tests/programs/fls.c built for i686 |
| `tests/expected/fls.32.stdout` | Captured on Windows 11 from tests/programs/fls.c built for i686 |
| `tests/expected/startup.exitcode` | Captured on Windows 11 from tests/programs/startup.c |
| `tests/expected/startup.meta` | Written with the capture of tests/programs/startup.c |
| `tests/expected/startup.stdout` | Captured on Windows 11 from tests/programs/startup.c |
| `tests/expected/startup.32.exitcode` | Captured on Windows 11 from tests/programs/startup.c built for i686 |
| `tests/expected/startup.32.meta` | Written with the capture of tests/programs/startup.c built for i686 |
| `tests/expected/startup.32.stdout` | Captured on Windows 11 from tests/programs/startup.c built for i686 |
| `tests/expected/sqlite_official.exitcode` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official.stdin |
| `tests/expected/sqlite_official.meta` | Written with the capture of the official sqlite3.exe with tests/programs/sqlite_official.stdin |
| `tests/expected/sqlite_official.stdout` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official.stdin |
| `tests/programs/file_info.c` | Original |
| `tests/expected/file_info.exitcode` | Captured on Windows 11 from tests/programs/file_info.c |
| `tests/expected/file_info.meta` | Written with the capture of tests/programs/file_info.c |
| `tests/expected/file_info.stdout` | Captured on Windows 11 from tests/programs/file_info.c |
| `tests/expected/file_info.32.exitcode` | Captured on Windows 11 from tests/programs/file_info.c built for i686 |
| `tests/expected/file_info.32.meta` | Written with the capture of tests/programs/file_info.c built for i686 |
| `tests/expected/file_info.32.stdout` | Captured on Windows 11 from tests/programs/file_info.c built for i686 |
| `tests/programs/file_attributes.c` | Original |
| `tests/expected/file_attributes.exitcode` | Captured on Windows 11 from tests/programs/file_attributes.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/file_attributes.meta` | Written with the capture of tests/programs/file_attributes.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/file_attributes.stdout` | Captured on Windows 11 from tests/programs/file_attributes.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/file_attributes.32.exitcode` | Captured on Windows 11 from tests/programs/file_attributes.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/file_attributes.32.meta` | Written with the capture of tests/programs/file_attributes.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/file_attributes.32.stdout` | Captured on Windows 11 from tests/programs/file_attributes.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/programs/filetime.c` | Original |
| `tests/expected/filetime.exitcode` | Captured on Windows 11 from tests/programs/filetime.c |
| `tests/expected/filetime.meta` | Written with the capture of tests/programs/filetime.c |
| `tests/expected/filetime.stdout` | Captured on Windows 11 from tests/programs/filetime.c |
| `tests/expected/filetime.32.exitcode` | Captured on Windows 11 from tests/programs/filetime.c built for i686 |
| `tests/expected/filetime.32.meta` | Written with the capture of tests/programs/filetime.c built for i686 |
| `tests/expected/filetime.32.stdout` | Captured on Windows 11 from tests/programs/filetime.c built for i686 |
| `tests/programs/args.c` | Original |
| `tests/programs/sqlite_official_args.c` | Original |
| `tests/expected/args.exitcode` | Captured on Windows 11 from tests/programs/args.c |
| `tests/expected/args.meta` | Written with the capture of tests/programs/args.c |
| `tests/expected/args.stdout` | Captured on Windows 11 from tests/programs/args.c |
| `tests/expected/args.32.exitcode` | Captured on Windows 11 from tests/programs/args.c built for i686 |
| `tests/expected/args.32.meta` | Written with the capture of tests/programs/args.c built for i686 |
| `tests/expected/args.32.stdout` | Captured on Windows 11 from tests/programs/args.c built for i686 |
| `tests/expected/sqlite_official_args.exitcode` | Captured on Windows 11 from the official sqlite3.exe with the arguments in tests/programs/sqlite_official_args.c |
| `tests/expected/sqlite_official_args.meta` | Written with the capture of the official sqlite3.exe with the arguments in tests/programs/sqlite_official_args.c |
| `tests/expected/sqlite_official_args.stdout` | Captured on Windows 11 from the official sqlite3.exe with the arguments in tests/programs/sqlite_official_args.c |
| `guest/kernel32/src/console.rs` | Original |
| `scripts/console-host.c` | Original |
| `scripts/run-typed.py` | Original |
| `tests/programs/console.c` | Original |
| `tests/programs/console.typed` | Original |
| `tests/programs/sqlite_official_typed.c` | Original |
| `tests/programs/sqlite_official_typed.typed` | Original |
| `tests/expected/console.exitcode` | Captured on Windows 11 from tests/programs/console.c |
| `tests/expected/console.meta` | Written with the capture of tests/programs/console.c |
| `tests/expected/console.stdout` | Captured on Windows 11 from tests/programs/console.c |
| `tests/expected/console.32.exitcode` | Captured on Windows 11 from tests/programs/console.c built for i686 |
| `tests/expected/console.32.meta` | Written with the capture of tests/programs/console.c built for i686 |
| `tests/expected/console.32.stdout` | Captured on Windows 11 from tests/programs/console.c built for i686 |
| `tests/expected/sqlite_official_typed.exitcode` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_typed.typed typed into it |
| `tests/expected/sqlite_official_typed.meta` | Written with the capture of the official sqlite3.exe with tests/programs/sqlite_official_typed.typed typed into it |
| `tests/expected/sqlite_official_typed.stdout` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_typed.typed typed into it |
| `guest/kernel32/src/environment.rs` | Original |
| `tests/programs/environment.c` | Original |
| `tests/expected/environment.exitcode` | Captured on Windows 11 from tests/programs/environment.c |
| `tests/expected/environment.meta` | Written with the capture of tests/programs/environment.c |
| `tests/expected/environment.stdout` | Captured on Windows 11 from tests/programs/environment.c |
| `tests/expected/environment.32.exitcode` | Captured on Windows 11 from tests/programs/environment.c built for i686 |
| `tests/expected/environment.32.meta` | Written with the capture of tests/programs/environment.c built for i686 |
| `tests/expected/environment.32.stdout` | Captured on Windows 11 from tests/programs/environment.c built for i686 |
| `tests/programs/heap_locks.c` | Original |
| `tests/expected/heap_locks.exitcode` | Captured on Windows 11 from tests/programs/heap_locks.c (scripts/diff-run.sh --capture heap_locks) |
| `tests/expected/heap_locks.stdout` | Captured on Windows 11 from tests/programs/heap_locks.c (scripts/diff-run.sh --capture heap_locks) |
| `tests/expected/heap_locks.meta` | Written with the capture of tests/programs/heap_locks.c (scripts/diff-run.sh --capture heap_locks) |
| `tests/expected/heap_locks.32.exitcode` | Captured on Windows 11 from tests/programs/heap_locks.c built for i686 (scripts/diff-run.sh --capture heap_locks.32) |
| `tests/expected/heap_locks.32.stdout` | Captured on Windows 11 from tests/programs/heap_locks.c built for i686 (scripts/diff-run.sh --capture heap_locks.32) |
| `tests/expected/heap_locks.32.meta` | Written with the capture of tests/programs/heap_locks.c built for i686 (scripts/diff-run.sh --capture heap_locks.32) |
| `tests/programs/kernel32_misc.c` | Original |
| `tests/expected/kernel32_misc.exitcode` | Captured on Windows 11 from tests/programs/kernel32_misc.c (scripts/diff-run.sh --capture kernel32_misc) |
| `tests/expected/kernel32_misc.stdout` | Captured on Windows 11 from tests/programs/kernel32_misc.c (scripts/diff-run.sh --capture kernel32_misc) |
| `tests/expected/kernel32_misc.meta` | Written with the capture of tests/programs/kernel32_misc.c (scripts/diff-run.sh --capture kernel32_misc) |
| `tests/expected/kernel32_misc.32.exitcode` | Captured on Windows 11 from tests/programs/kernel32_misc.c built for i686 (scripts/diff-run.sh --capture kernel32_misc.32) |
| `tests/expected/kernel32_misc.32.stdout` | Captured on Windows 11 from tests/programs/kernel32_misc.c built for i686 (scripts/diff-run.sh --capture kernel32_misc.32) |
| `tests/expected/kernel32_misc.32.meta` | Written with the capture of tests/programs/kernel32_misc.c built for i686 (scripts/diff-run.sh --capture kernel32_misc.32) |
| `tests/programs/unwind.c` | Original |
| `tests/expected/unwind.exitcode` | Captured on Windows 11 from tests/programs/unwind.c (scripts/diff-run.sh --capture unwind) |
| `tests/expected/unwind.stdout` | Captured on Windows 11 from tests/programs/unwind.c (scripts/diff-run.sh --capture unwind) |
| `tests/expected/unwind.meta` | Written with the capture of tests/programs/unwind.c (scripts/diff-run.sh --capture unwind) |
| `tests/expected/unwind.32.exitcode` | Captured on Windows 11 from tests/programs/unwind.c built for i686 (scripts/diff-run.sh --capture unwind.32) |
| `tests/expected/unwind.32.stdout` | Captured on Windows 11 from tests/programs/unwind.c built for i686 (scripts/diff-run.sh --capture unwind.32) |
| `tests/expected/unwind.32.meta` | Written with the capture of tests/programs/unwind.c built for i686 (scripts/diff-run.sh --capture unwind.32) |
| `.github/workflows/release.yml` | Adapted from `examples/release.yml` in AbyssinianSystems/release-workflows, commit `f263b44ed3dfff800798ba3a0fbf21e1df7a1a9e` (GPL-3.0-or-later) |
| `.github/workflows/merge-up.yml` | Adapted from `examples/merge-up.yml` in AbyssinianSystems/release-workflows, commit `f263b44ed3dfff800798ba3a0fbf21e1df7a1a9e` (GPL-3.0-or-later) |
| `CHANGELOG.md` | Original |
| `docs/releasing.md` | Adapted; Rihoj's own code from RustyTavern/RustyTavern, commit `3e98c34360586701737fff71a5e4ae2f416b121b55f4039e068f84dab8d564c2` (AGPL-3.0-or-later there), relicensed by Rihoj for Bathyal |
| `.github/release.json` | Original |
| `scripts/setup-build.sh` | Original |
| `scripts/package.sh` | Original |
| `scripts/check-archive.sh` | Original |
| `tests/programs/timezone.c` | Original |
| `tests/programs/sqlite_official_time.c` | Original |
| `tests/programs/sqlite_official_time.stdin` | Original |
| `tests/programs/sqlite_official_write.c` | Original |
| `tests/programs/sqlite_official_write.stdin` | Original |
| `tests/expected/sqlite_official_write.exitcode` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_write.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_write.meta` | Written with the capture of the official sqlite3.exe with tests/programs/sqlite_official_write.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_write.stdout` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_write.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `runner/tests/host_zone.c` | Original |
| `runner/tests/host_zone.rs` | Original |
| `runner/tests/common/mod.rs` | Original |
| `runner/tests/find_times.c` | Original |
| `runner/tests/find_times.rs` | Original |
| `docs/adr/ADR-025-guest-programs-use-the-host-time-zone.md` | Original |
| `docs/adr/ADR-026-read-only-on-the-host.md` | Original |
| `tests/expected/sqlite_official_time.exitcode` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_time.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_time.meta` | Written with the capture of the official sqlite3.exe with tests/programs/sqlite_official_time.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_time.stdout` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_time.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/timezone.exitcode` | Captured on Windows 11 from tests/programs/timezone.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/timezone.meta` | Written with the capture of tests/programs/timezone.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/timezone.stdout` | Captured on Windows 11 from tests/programs/timezone.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/timezone.32.exitcode` | Captured on Windows 11 from tests/programs/timezone.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/timezone.32.meta` | Written with the capture of tests/programs/timezone.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/timezone.32.stdout` | Captured on Windows 11 from tests/programs/timezone.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/programs/delete_on_close.c` | Original |
| `tests/programs/sqlite_official_sort.c` | Original |
| `tests/programs/sqlite_official_sort.stdin` | Original |
| `tests/programs/current_directory.c` | Original |
| `tests/programs/process_times.c` | Original |
| `tests/programs/format_message.c` | Original |
| `tests/programs/sqlite_official_shell.c` | Original |
| `tests/programs/sqlite_official_shell.stdin` | Original |
| `tests/programs/sqlite_official_missing.c` | Original |
| `tests/expected/current_directory.exitcode` | Captured on Windows 11 from tests/programs/current_directory.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/current_directory.meta` | Written with the capture of tests/programs/current_directory.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/current_directory.stdout` | Captured on Windows 11 from tests/programs/current_directory.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/current_directory.32.exitcode` | Captured on Windows 11 from tests/programs/current_directory.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/current_directory.32.meta` | Written with the capture of tests/programs/current_directory.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/current_directory.32.stdout` | Captured on Windows 11 from tests/programs/current_directory.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/process_times.exitcode` | Captured on Windows 11 from tests/programs/process_times.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/process_times.meta` | Written with the capture of tests/programs/process_times.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/process_times.stdout` | Captured on Windows 11 from tests/programs/process_times.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/process_times.32.exitcode` | Captured on Windows 11 from tests/programs/process_times.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/process_times.32.meta` | Written with the capture of tests/programs/process_times.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/process_times.32.stdout` | Captured on Windows 11 from tests/programs/process_times.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/format_message.exitcode` | Captured on Windows 11 from tests/programs/format_message.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/format_message.meta` | Written with the capture of tests/programs/format_message.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/format_message.stdout` | Captured on Windows 11 from tests/programs/format_message.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/format_message.32.exitcode` | Captured on Windows 11 from tests/programs/format_message.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/format_message.32.meta` | Written with the capture of tests/programs/format_message.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/format_message.32.stdout` | Captured on Windows 11 from tests/programs/format_message.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_shell.exitcode` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_shell.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_shell.meta` | Written with the capture of the official sqlite3.exe with tests/programs/sqlite_official_shell.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_shell.stdout` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_shell.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_missing.exitcode` | Captured on Windows 11 from the official sqlite3.exe with the arguments in tests/programs/sqlite_official_missing.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_missing.meta` | Written with the capture of the official sqlite3.exe with the arguments in tests/programs/sqlite_official_missing.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_missing.stdout` | Captured on Windows 11 from the official sqlite3.exe with the arguments in tests/programs/sqlite_official_missing.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/delete_on_close.exitcode` | Captured on Windows 11 from tests/programs/delete_on_close.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/delete_on_close.meta` | Written with the capture of tests/programs/delete_on_close.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/delete_on_close.stdout` | Captured on Windows 11 from tests/programs/delete_on_close.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/delete_on_close.32.exitcode` | Captured on Windows 11 from tests/programs/delete_on_close.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/delete_on_close.32.meta` | Written with the capture of tests/programs/delete_on_close.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/delete_on_close.32.stdout` | Captured on Windows 11 from tests/programs/delete_on_close.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_sort.exitcode` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_sort.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_sort.meta` | Written with the capture of the official sqlite3.exe with tests/programs/sqlite_official_sort.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_sort.stdout` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_sort.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/programs/find_ex.c` | Original |
| `tests/expected/find_ex.exitcode` | Captured on Windows 11 from tests/programs/find_ex.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/find_ex.meta` | Written with the capture of tests/programs/find_ex.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/find_ex.stdout` | Captured on Windows 11 from tests/programs/find_ex.c; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/find_ex.32.exitcode` | Captured on Windows 11 from tests/programs/find_ex.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/find_ex.32.meta` | Written with the capture of tests/programs/find_ex.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/find_ex.32.stdout` | Captured on Windows 11 from tests/programs/find_ex.c built for i686; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/programs/sqlite_official_fsdir.c` | Original |
| `tests/programs/sqlite_official_fsdir.stdin` | Original |
| `tests/expected/sqlite_official_fsdir.exitcode` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_fsdir.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_fsdir.meta` | Written with the capture of the official sqlite3.exe with tests/programs/sqlite_official_fsdir.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
| `tests/expected/sqlite_official_fsdir.stdout` | Captured on Windows 11 from the official sqlite3.exe with tests/programs/sqlite_official_fsdir.stdin; WSL interop was off, so a stand-in for `diff-run.sh --capture`, run from Git Bash, wrote it |
