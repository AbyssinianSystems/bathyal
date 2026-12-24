# 32-bit programs (M4)

Decided 2026-12-19 by Rihoj: WoW64 in one process. One 64-bit `bathyal` runs both 32-bit and 64-bit programs. 32-bit guest code runs natively in compatibility mode, the way Windows' WoW64 and Wine run it. This note is the plan; each part is confirmed or corrected by tests as it lands.

## Shape

```
app32.exe -> kernel32.dll (i686) -> ntdll.dll (i686) -> thunk to the 64-bit ABI -> trap -> nt/ (unchanged ABI)
```

- **Code segment.** 32-bit code runs with Linux's 32-bit user code selector, `0x23`. Windows reports the same value. The host enters it with a far return, and nothing changes for 64-bit programs.
- **Address space.** Everything a 32-bit process can see lies below 2 GB, as on Windows without large-address awareness. That covers images, stacks, heaps, the PEB, the TEBs and process parameters. nt's address-space table gets a per-process upper limit.
- **Guest DLLs.** ntdll, kernel32, msvcrt, user32 and gdi32 are also built for `i686-pc-windows-gnu`, into `guest/target/i686-pc-windows-gnu/release`. The runner picks the set by the executable's machine type.
- **System calls.** Thunking happens inside the guest, as Windows' `wow64.dll` does it in user mode:
  - The i686 ntdll converts its 32-bit structures (`UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, ...) to their 64-bit layouts on its own stack, then traps with the call number and a pointer to the 64-bit arguments.
  - It copies results back afterwards.
  - Because everything sits below 4 GB, a 32-bit pointer widens to a 64-bit one unchanged. nt keeps one ABI and stays unaware of bitness, except at process and thread setup.
- **Trap instruction.** 32-bit code cannot use `syscall` on Intel CPUs. The i686 ntdll far-calls a 64-bit stub through CS `0x33` (ADR-011, which replaced `int 0x80`). The stub moves the widened arguments into the x64 system call registers and stack slots, runs `syscall` as a 64-bit ntdll stub does, and far-returns to CS `0x23`. So every NT call reaches nt the same way, Syscall User Dispatch traps it on Linux, nothing depends on Linux's ia32 emulation, and Bathyal's own kernel needs no `int 0x80` handler. nt maps the stub at process start into a read-execute page below 2 GB that is not in the address-space table, so the guest cannot free or reprotect it (`nt/src/wow64_stub.rs`), and passes its address in `abi::ProcessInfo`. A second stub in that page calls the host's clock function, with no trap (ADR-021).
- **TEB and PEB.** As in WoW64:
  - Each thread has a 64-bit TEB (GS base, as now) and a 32-bit TEB 0x2000 bytes after it. The process has a 32-bit PEB beside the 64-bit one.
  - The FS base points at the 32-bit TEB, where `fs:[0x18]` is its own address and `fs:[0x30]` the PEB.
- **FS swap.** glibc's TLS lives at the FS base, and host code runs only in signal handlers and thread setup. So the signal handler starts in assembly:
  - If the interrupted code segment is `0x23`, it saves the guest FS base and loads the host's (`rdfsbase` and `wrfsbase`). The host's FS base is kept in the first word of the thread's signal stack, which is aligned to its size, so the backend needs nothing from the TEB layout.
  - It swaps back before returning to the guest.
  - DS, ES and FS hold the flat user data selector `0x2b`: in compatibility mode a null selector faults on use. The FS base is then set with `wrfsbase`; Linux keeps it across context switches when FSGSBASE is enabled.
  - FSGSBASE is required; this machine has it. Without it, 32-bit programs fail to start with a clear message.
- **Exceptions.** x86 exception handling is a chain of frames at `fs:[0]`, not unwind tables. The i686 ntdll gets its own dispatcher. nt delivers faults with an x86 `CONTEXT` and `EXCEPTION_RECORD` on the 32-bit stack, and reads the same layouts back in `NtContinue` and `NtRaiseException`, so the thunks pass those pointers unchanged. This conversion sits in nt, not in the thunks, because windows-sys has no x64 `CONTEXT` when built for x86.
- **PE loader.** PE32 images: optional header magic 0x10B, 32-bit import thunks, `HIGHLOW` relocations, the 32-bit TLS directory.

## Status

As of 2026-12-19, all 18 tests match Windows as 32-bit builds, sqlite and the three SEH tests included, and CI fails if any test skips its 32-bit build. In place:

- PE32 loading below 2 GB (`nt/src/pe.rs`, `nt/src/loader.rs`), a 2 GB limit on the address space (`nt/src/vm.rs`), and `Platform::map_below`, which on Linux takes the lowest free gap in `/proc/self/maps`.
- Thread setup: the 32-bit TEB with its `NT_TIB32`, client id and TLS slots, and a stdcall start frame (`nt/src/thread.rs`). The start block of a 32-bit process is an `abi::StartBlock32`, whose `ProcessInfo` gives the i686 ntdll what it needs to build the 32-bit PEB and process parameters (`guest/ntdll/src/process32.rs`).
- Compatibility-mode entry and the signal trampolines in `platform-linux`. A call through the stub arrives under CS `0x33` but with the guest's FS base, so the trampolines swap FS whenever its base is not the host's, and a context NtContinue replaces resumes under CS `0x23`.
- The i686 ntdll's thunks (`guest/ntdll/src/wow64.rs`): each call's arguments are described by kind (value, handle, pointer-sized, `IO_STATUS_BLOCK`, `OBJECT_ATTRIBUTES`, `UNICODE_STRING`, handle array, `MEMORY_BASIC_INFORMATION`, `SYSTEM_BASIC_INFORMATION`, and the rename and link information of `NtSetInformationFile`). The 64-bit structures come from windows-sys (`OBJECT_ATTRIBUTES64`, `IO_STATUS_BLOCK64`, `STRING64`, `MEMORY_BASIC_INFORMATION64`), except `FILE_RENAME_INFORMATION`, which windows-sys has only at the native size: its widened handle offset is written out, with asserts on the x86 field order.
- The i686 msvcrt: the 32-byte `_iobuf`, `_iob` exported as data (32-bit MinGW programs index it directly), an x86 va_list in the printf engine (4-byte slots, 8 for doubles and 64-bit integers; `I`, `z` and `t` are pointer-sized), and the 32-bit-time functions MinGW's i686 default `time_t` uses (`time`, `_wstat`; `localtime`, `_findfirst` and `_findnext` are stubs, as their 64-bit versions are).
- Exceptions (`nt/src/exception32.rs`, `guest/ntdll/src/seh32.rs`): x86 delivery, vectored handlers, the `fs:[0]` chain with bounds checks, `RtlRaiseException`, `RtlUnwind`, and the top-level filter. Limits are in `docs/syscalls.md`, Exceptions.
- What MinGW's i686 startup code asks for: `GetModuleHandleA`/`W` are logged stubs that report `ERROR_MOD_NOT_FOUND` (right for `libgcc_s_dw2-1.dll`, which libgcc's frame registration looks for), and `setlocale` answers a query with "C", which libmingwex's code page lookup falls back to.

Not yet, each logged as not implemented where it is reached:

- Calls whose structures differ by bitness and are not converted yet: `NtQuerySystemInformation` classes other than SystemBasicInformation, and `NtQueryVirtualMemory` classes other than MemoryBasicInformation.

## Done when

The M1 to M3 test programs, built with `i686-w64-mingw32-gcc`, produce the same output and exit codes as on Windows (which runs them under WoW64), in CI, next to the 64-bit builds.

## Open questions

- Syscall User Dispatch intercepting `int 0x80` from compatibility mode: no longer used since ADR-011. It was confirmed on WSL2's 6.6 kernel and on the CI runner before the far call replaced it.
- A 64-bit guest's `int 0x80`: still trapped and answered as an NT call, where Windows raises an access violation. Not decided yet (ADR-011).
- Test naming, settled: `scripts/build-tests.sh` builds `build/tests/NAME.32.exe` beside `NAME.exe`, and expected output is `tests/expected/NAME.32.*`, captured on Windows separately. `// bathyal-skip-32: REASON` skips the 32-bit build; `// bathyal-pending-32: REASON` marks a 32-bit test Bathyal cannot pass yet.

<!-- Throwaway line for a branch rule test. Never merged. -->
