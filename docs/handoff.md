# Windows compatibility runtime: Claude Code handoff

Dec 17, 2026 · @Rihoj

## Goal and context

Bathyal is a Rust runtime that runs unmodified Windows PE programs by acting as the Windows NT kernel and its core services. It runs on Linux first and on its own Rust kernel later. The program’s own code runs natively on the CPU; every system call it makes is answered by Bathyal.

- **Two backends, one personality:** the NT personality (loader, object manager, NT calls) talks only to a platform trait. The Linux backend implements it first; Bathyal’s own kernel implements it later. The same test suite must pass on both.
- **Host for now:** Linux x86\_64 under WSL2 on a Windows 11 desktop, Wayland through WSLg.
- **Inspiration:** Raven (mirkobrombin/raven), a C++ runtime with the same userspace architecture. Raven’s host runtime is GPL-3.0-or-later, its guest adapters MIT.
- **Longer term:** Bathyal is one route in a larger setup with a hidden Windows VM fallback for apps it can’t run. Out of scope for this handoff.
- **Not a goal:** kernel anti-cheat titles or Windows `.sys` drivers. Anti-cheat checks for genuine Windows on purpose.

## Decisions already made

| Decision | Choice | Why |
| --- | --- | --- |
| License | GPL-3.0-or-later | Allows studying and porting code from Raven (GPL-3.0+) and Wine (LGPL-2.1+). Bathyal’s own kernel is ours, so one license covers everything. Commercial support or services stay possible. |
| Language | Rust, host, guest and kernel | Memory safety for a large, low-level surface. |
| Architecture | A platform trait between the NT personality and the kernel underneath | NT code never calls Linux directly, so the backend can be swapped without touching it. |
| Backend order | Linux userspace backend first, Bathyal’s own kernel second | Linux brings drivers, debugging and fast iteration while the NT side is built. The test suite then becomes the kernel’s spec. |
| Linux kernel changes | None. Use existing features only: Syscall User Dispatch, `ntsync`, Landlock, seccomp | Linux kernel modules would need GPL-2.0 and a maintained fork. Kernel work happens in Bathyal’s own kernel instead. |
| Win32 type definitions | windows-rs metadata (MIT) | Microsoft’s own signatures; no hand-transcribed headers. |
| Direct3D | Reuse DXVK (zlib) and vkd3d-proton (LGPL-2.1+) later | Loaded as separate PE DLLs; not reimplemented. |
| Test oracle | Real Windows, on the dev desktop | Same MinGW-built test programs run on Windows and on Bathyal; outputs diffed. |
| Dev setup | Windows 11 desktop with WSL2; lavapipe (software Vulkan) for graphics tests; QEMU/KVM on Sonic for the kernel phase | No dual boot. Vulkan inside WSL2 is a translation layer, so lavapipe keeps graphics tests deterministic. |

## Repo skeleton to create

A Cargo workspace named `bathyal`.

```text
bathyal/
  Cargo.toml            # workspace
  LICENSE               # GPL-3.0 full text
  PROVENANCE.md         # original vs ported code, with source repo + commit
  README.md
  platform/             # the platform trait: memory, threads, sync, faults, syscall entry, files, time
  platform-linux/       # Linux backend (userspace) implementing the trait
  nt/                   # NT personality: PE loader, object manager, NT calls; uses only platform/
  runner/               # Linux binary wiring nt/ to platform-linux/
  guest/                # PE DLLs, built for x86_64-pc-windows-gnu (i686 later)
    ntdll/
    kernel32/
  kernel/               # later: Bathyal's own kernel (not created in Milestone 1)
  tests/
    programs/           # C test programs, built with MinGW-w64
    expected/           # output captured on real Windows
  scripts/
    build-tests.sh
    diff-run.sh         # run a test on Bathyal, diff against expected/
  .github/workflows/ci.yml
```

- Only `platform-linux/` and `runner/` may call Linux APIs. Anything in `nt/` that needs the OS goes through the platform trait.
- Add SPDX headers (`// SPDX-License-Identifier: GPL-3.0-or-later`) to every source file.
- `PROVENANCE.md` is mandatory from the first commit: every ported file or function names its origin (repo, path, commit) and license. Original code is marked original.
- CI builds every crate and the guest DLLs, builds the MinGW tests and runs the diff harness.

## First task: Milestone 1

Run a 64-bit console program that calls `WriteConsoleW` and `ExitProcess`, loaded by a Rust PE loader, with output and exit code matching real Windows.

1. Scaffold the workspace above.
2. Write `tests/programs/hello.c`: print a UTF-16 string with `WriteConsoleW` to the standard output handle, then `ExitProcess(42)`. Build it with `x86_64-w64-mingw32-gcc`. Capture its output and exit code on Windows into `tests/expected/`.
3. Define the first platform trait methods Milestone 1 needs (map memory with protections, set a thread’s GS base, enter guest code, receive guest-to-host calls, write to stdout, exit) and implement them in `platform-linux/`.
4. PE loader in `nt/`: parse DOS and PE headers, map sections at the image base (relocate if needed), apply base relocations, resolve imports against Bathyal’s own guest DLLs, build TEB and PEB stubs, point GS at the TEB, set up a stack, jump to the entry point. GS must be set before entry: MinGW’s startup code reads the TEB through GS before `main` runs.
5. Guest stubs: `kernel32.dll` exports `GetStdHandle`, `WriteConsoleW` and `ExitProcess`, forwarding to the host. Pick and document the guest-to-host call mechanism.
6. `scripts/diff-run.sh hello.exe` prints the same text and exits 42.
7. CI runs step 6.

**Done when:** `hello.exe` runs under the runtime with output and exit code identical to Windows, in CI, and `PROVENANCE.md` lists every file.

### M1 note (Dec 17, 2026, decided by Rihoj)

Two findings changed steps 2, 4 and 5:

- **`WriteConsoleW` fails when stdout is redirected.** On Windows it returns error 1 (`ERROR_INVALID_FUNCTION`) and writes nothing when stdout is a pipe (files not yet observed), and WSL interop always hands Windows a pipe. So `hello.c` calls `WriteConsoleW` first and, if it fails, writes `WriteConsoleW failed: <error>` and then the text with `WriteFile`. Captured through a pipe, Windows prints the error line and the text; Bathyal must reproduce both the failure and the fallback.
- **The default MinGW CRT imports 37 functions** (14 from `kernel32`, 23 from `msvcrt.dll`). For M1, `hello.c` builds with `-nostdlib -e entry` and formats numbers by hand, so it imports five `kernel32` functions: `GetStdHandle`, `WriteConsoleW`, `WriteFile`, `GetLastError`, `ExitProcess`.
- **GS is still tested.** `hello.c` checks that `NtCurrentTeb()` (an inline GS read, not an import) has `NT_TIB.Self` pointing back at itself and prints `teb ok` or `teb bad`. `GetLastError` reads `LastErrorValue` from the TEB through GS.
- **CRT startup moves to M2** as its own test: a default MinGW build of the same program, which brings `msvcrt.dll` and the remaining `kernel32` exports.
- **Guest-to-host call mechanism:** `kernel32` calls `ntdll`, whose stubs run a real `syscall` instruction; on Linux, Syscall User Dispatch traps it. See `docs/syscalls.md`.
- **ConPTY capture** (real console fidelity: modes, colors, cursor) is worth building around M5, not for M1.

## Known hard problems

Each is solved in the milestone listed, not before.

| Problem | Milestone | Approach on Linux |
| --- | --- | --- |
| GS must point at the TEB | M1 | `arch_prctl(ARCH_SET_GS)` per guest thread; glibc uses FS, so GS is free |
| SEH needs fault delivery with full register context | M2 | Linux signal handler converts the fault into a Windows exception record |
| Memory semantics: 64K granularity, reserve vs commit, guard pages, section objects | M2 | `mmap` and `mprotect` for most; section objects are the hard part |
| Sync performance, `WaitForMultipleObjects` wait-all | M2 | `ntsync` where the kernel has it, instead of futexes or a server round trip |
| Raw syscalls that skip `ntdll` | M10 | Syscall User Dispatch traps them and redirects to the NT layer |
| Windows kernel drivers (`.sys`) | Out of scope | Includes most kernel anti-cheat |

## Rules and constraints

- **No Microsoft code.** Never disassemble, decompile or copy Microsoft binaries or leaked source. Use documentation, windows-rs metadata, observed behavior on real Windows, and GPL/LGPL-compatible sources only.
- **Ported code is recorded.** Anything taken from Raven, Wine or another project gets a `PROVENANCE.md` entry before the commit lands.
- **Behavior comes from tests.** Each new API gets a MinGW test program and an expected output captured on Windows. No test, no claim that it works.
- **Respect the platform boundary.** `nt/` never calls Linux directly. If the trait is missing something, extend the trait.
- **No Linux kernel modules or patches.** Kernel-level work waits for Bathyal’s own kernel.
- **Stay in scope.** Implement only what the current milestone’s test programs call. Stub everything else with a logged `STATUS_NOT_IMPLEMENTED`.
- **Ask before widening scope** or changing any decision in the table above.
- **Commits:** small, one concern each, with the attribution lines the session requires.

## Open questions

- [x] Project name: Bathyal.
- [x] Dev machine: Windows 11 desktop with WSL2 for the Linux backend; QEMU/KVM on Sonic for the kernel phase. No dual boot.
- [x] Hosting: public repo in the Abyssinian Systems GitHub org.
- [ ] Guest-to-host call mechanism for Milestone 1 (for example a trap instruction caught by the host, or a shared-memory channel). Claude Code proposes; Rihoj decides.
- [ ] Kernel boot path for the kernel track (a bootloader such as Limine, or QEMU’s direct kernel load). Decided when that track starts.

The milestone plan lives in a separate doc.
