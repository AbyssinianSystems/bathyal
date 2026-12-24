# Windows compatibility runtime: milestones

Dec 17, 2026 · @Rihoj

Ten milestones take Bathyal from one console program to a first real game on its Linux backend. A kernel track (K1 to K4) then moves it onto Bathyal’s own kernel, rerunning the same tests. Each milestone ends at a gate: its test programs match real Windows in CI.

## Roadmap

*Diagram: Ten gated milestones on Linux, then a kernel track that reruns the same tests (roadmap · 10 Linux milestones in 4 phases, plus a 4-step kernel track)*

Each phase opens only after the previous phase’s test programs match Windows output in CI.

## Milestones

Each milestone builds only what its test programs call; everything else stays a logged stub.

| # | Milestone | Scope | Done when |
| --- | --- | --- | --- |
| M1 | Hello console | First platform trait methods and their Linux implementation; Rust PE loader; TEB and PEB stubs with GS pointing at the TEB; `kernel32` stubs for `GetStdHandle`, `WriteConsoleW`, `WriteFile`, `GetLastError`, `ExitProcess`; guest-to-host call path (`syscall` trapped by Syscall User Dispatch). `hello.exe` is built `-nostdlib`, checks its TEB through GS, and falls back to `WriteFile` when `WriteConsoleW` fails on a redirected handle | `hello.exe` output and exit code 42 match Windows, in CI. Closed Dec 18, 2026 |
| M2 | NT core | Handles, files, directories, threads, events, mutexes, semaphores (`ntsync` where available), virtual memory with 64K granularity and reserve vs commit, TLS, structured exceptions from Linux signals; default MinGW CRT startup (`msvcrt.dll` and the `kernel32` exports it needs), tested by a default build of `hello.c` | The console test suite runs diff-clean against Windows output. Closed Dec 18, 2026 |
| M3 | Real console app | Whatever a real tool needs beyond M2 (SQLite shell or 7-Zip CLI) | The tool completes a real workload with output matching Windows. Closed Dec 18, 2026 with the SQLite shell |
| M4 | 32-bit programs | i686 guest DLLs, 32-bit and 64-bit side by side | M1 to M3 tests pass as 32-bit builds |
| M5 | First window | `user32` and `gdi32` basics on Wayland (WSLg during development): windows, message loop, keyboard, mouse, painting | A test window with a button opens and responds to clicks. Closed Dec 23, 2026 with `window_visible` |
| M6 | Direct3D | Load DXVK as PE DLLs; Vulkan surface on Wayland; lavapipe in CI | A Direct3D 11 triangle matches a reference image captured on Windows |
| M7 | Registry and prefix | Persistent registry hives, a `C:` drive prefix, snapshot and restore | A program’s registry writes survive a restart; a snapshot restores cleanly |
| M8 | Installers | NSIS and Inno Setup first, then MSI and the Visual C++ redistributables | Notepad++ installs from its own installer and starts |
| M9 | Sandbox | Landlock and seccomp confinement, per-path grants, a refusal log | A program can’t read outside granted paths, and each refusal is logged |
| M10 | First real game | Whatever one game from Rihoj’s library needs (no kernel anti-cheat); Syscall User Dispatch for raw syscalls | The game installs, launches and is playable |

## Release 0.1

Decided by Rihoj, Dec 24, 2026 (UTC). 0.1 ships when the official 64-bit `sqlite3.exe` from sqlite.org works on Bathyal: it answers piped input as on Windows, takes its own arguments, and can be typed into in a terminal. There is no fallback to a build of our own. Issue [#104](https://github.com/AbyssinianSystems/bathyal/issues/104) lists what is left. It comes before M6 and the kernel track, because it is the first program Bathyal runs that this project did not compile.

## Kernel track

Paused until 0.1 ships (Rihoj, Dec 24, 2026 UTC).

The kernel track starts once M4 passes and runs alongside M5 onward. Bathyal’s own kernel implements the same platform trait, and the existing test programs are its spec. Development runs in QEMU/KVM on Sonic.

| # | Milestone | Scope | Done when |
| --- | --- | --- | --- |
| K1 | Boots in QEMU | Rust kernel boots under QEMU/KVM; serial console; gdb stub reachable over Tailscale | The kernel boots, prints to serial and stops at a breakpoint |
| K2 | Native platform trait | Memory, threads, scheduling, faults, syscall entry, time and a ramdisk, implemented in the kernel | M1 to M3 test programs pass on the kernel with the same diffs as on Linux |
| K3 | virtio devices | virtio disk, input and GPU (Vulkan passthrough) | M5 and M6 test programs pass in the VM |
| K4 | Real hardware | Drivers for one real machine, starting with storage and input | Bathyal’s kernel boots on real hardware and runs the M3 workload |

## Rules for every milestone

- **The gate is a test, not a demo.** A milestone closes only when its test programs pass in CI against output captured on real Windows.
- **One test suite, two backends.** Every test that passes on Linux must later pass on Bathyal’s kernel unchanged.
- **Respect the platform boundary.** NT code never calls Linux directly; missing capabilities extend the platform trait.
- **No Microsoft code.** No disassembly, decompiling or leaked source. Documentation, windows-rs metadata and observed behavior only.
- **Provenance first.** Anything ported from Raven or Wine gets a `PROVENANCE.md` entry before it lands.
- **No Linux kernel modules or patches.** Kernel-level work happens in Bathyal’s own kernel.
- **Order can change** after M5. Registry (M7) may need to move earlier if installers or apps demand it sooner.
- **Dates live on GitHub.** The [milestones](https://github.com/AbyssinianSystems/bathyal/milestones) and the [project board](https://github.com/orgs/AbyssinianSystems/projects/3) hold start and target dates. Everything after 0.1 is a placeholder until there is more history to plan from.
