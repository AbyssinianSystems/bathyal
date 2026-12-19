# 32-bit programs (M4)

Decided 2026-12-19 by Rihoj: WoW64 in one process. One 64-bit `bathyal` runs both 32-bit and 64-bit programs. 32-bit guest code runs natively in compatibility mode, the way Windows' WoW64 and Wine run it. This note is the plan; each part is confirmed or corrected by tests as it lands.

## Shape

```
app32.exe -> kernel32.dll (i686) -> ntdll.dll (i686) -> thunk to the 64-bit ABI -> trap -> nt/ (unchanged ABI)
```

- **Code segment.** 32-bit code runs with Linux's 32-bit user code selector, `0x23`. Windows reports the same value. The host enters it with a far return, and nothing changes for 64-bit programs.
- **Address space.** Everything a 32-bit process can see lies below 2 GB, as on Windows without large-address awareness. That covers images, stacks, heaps, the PEB, the TEBs and process parameters. nt's address-space table gets a per-process upper limit.
- **Guest DLLs.** ntdll, kernel32 and msvcrt are also built for `i686-pc-windows-gnu`, into `guest/target/i686-pc-windows-gnu/release`. The runner picks the set by the executable's machine type.
- **System calls.** Thunking happens inside the guest, as Windows' `wow64.dll` does it in user mode:
  - The i686 ntdll converts its 32-bit structures (`UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, ...) to their 64-bit layouts on its own stack, then traps with the call number and a pointer to the 64-bit arguments.
  - It copies results back afterwards.
  - Because everything sits below 4 GB, a 32-bit pointer widens to a 64-bit one unchanged. nt keeps one ABI and stays unaware of bitness, except at process and thread setup.
- **Trap instruction.** 32-bit code cannot use `syscall` on Intel CPUs. The trap is `int 0x80`, which Syscall User Dispatch also intercepts; the first M4 step checks that. If it doesn't work, the fallback is a far call into a 64-bit code stub that runs `syscall`.
- **TEB and PEB.** As in WoW64:
  - Each thread has a 64-bit TEB (GS base, as now) and a 32-bit TEB 0x2000 bytes after it. The process has a 32-bit PEB beside the 64-bit one.
  - The FS base points at the 32-bit TEB, where `fs:[0x18]` is its own address and `fs:[0x30]` the PEB.
- **FS swap.** glibc's TLS lives at the FS base, and host code runs only in signal handlers and thread setup. So the signal handler starts in assembly:
  - If the interrupted code segment is `0x23`, it saves the guest FS base and loads the host's (`rdfsbase` and `wrfsbase`). The host's FS base is kept in the 64-bit TEB's private area, reached through GS.
  - It swaps back before returning to the guest.
  - FSGSBASE is required; this machine has it. Without it, 32-bit programs fail to start with a clear message.
- **Exceptions.** x86 exception handling is a chain of frames at `fs:[0]`, not unwind tables. The i686 ntdll gets its own dispatcher. nt delivers faults with an x86 `CONTEXT` and `EXCEPTION_RECORD` on the 32-bit stack.
- **PE loader.** PE32 images: optional header magic 0x10B, 32-bit import thunks, `HIGHLOW` relocations, the 32-bit TLS directory.

## Done when

The M1 to M3 test programs, built with `i686-w64-mingw32-gcc`, produce the same output and exit codes as on Windows (which runs them under WoW64), in CI, next to the 64-bit builds.

## Open questions

- Syscall User Dispatch intercepting `int 0x80` from compatibility mode: confirmed on WSL2's 6.6 kernel on 2026-12-19, with a native probe that far-returns to CS `0x23` and gets SIGSYS with the call number in `eax`. Not yet seen on the CI runner.
- How the test harness names the 32-bit builds and their expected output, probably `NAME.32.exe` and `tests/expected/NAME.32.*`, captured on Windows separately.
