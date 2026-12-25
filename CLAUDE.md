# Bathyal

Bathyal is a Rust runtime that runs unmodified Windows PE programs by acting as the Windows NT kernel and its core services. It runs on Linux first and on its own Rust kernel later. Guest code runs natively on the CPU; every system call it makes is answered by Bathyal.

- Repo: public, in the Abyssinian Systems GitHub org
- License: GPL-3.0-or-later; `guest/` adds a section 7 exception for the Windows programs that load it (ADR-017)
- Owner: Rihoj (James Ray)

## Architecture

The NT personality talks only to a platform trait. Backends implement the trait.

```
platform/        the platform trait: memory, threads, sync, faults, syscall entry, files, time
platform-linux/  Linux backend (userspace) implementing the trait
nt/              NT personality: PE loader, object manager, NT calls. Uses only platform/
runner/          Linux binary wiring nt/ to platform-linux/
guest/           PE DLLs (ntdll, kernel32, ...) built for x86_64-pc-windows-gnu (i686 later)
kernel/          later: Bathyal's own kernel. Do not create until the kernel track starts
tests/programs/  C test programs, built with MinGW-w64
tests/expected/  output and exit codes captured on real Windows
scripts/         build-tests.sh, diff-run.sh
```

- Only `platform-linux/` and `runner/` may call Linux APIs. If `nt/` needs something from the OS, extend the platform trait.
- No Linux kernel modules or kernel patches. Use existing kernel features only: Syscall User Dispatch, `ntsync`, Landlock, seccomp.
- Direct3D comes from DXVK and vkd3d-proton loaded as PE DLLs. Do not reimplement Direct3D.
- Win32 types and signatures come from windows-rs metadata. Do not hand-transcribe headers.

## Environment

- Development happens in WSL2 (Ubuntu) on a Windows 11 desktop. The repo lives in the WSL filesystem, not under `/mnt/c`.
- Wayland comes from WSLg. Graphics tests use lavapipe (software Vulkan) so results are deterministic.
- Real Windows is the test oracle: WSL can run `.exe` files directly on the Windows host, so `diff-run.sh` captures Windows output and Bathyal output from the same shell.
- The kernel track (later) runs in QEMU/KVM on Sonic, a homelab host reachable over Tailscale.

## Commands

```sh
rustup target add x86_64-pc-windows-gnu i686-pc-windows-gnu    # once (rust-toolchain.toml lists both)
cargo build --workspace                                        # host crates (bathyal binary)
(cd guest && cargo build --release)                            # guest DLLs: run from guest/ so its .cargo/config.toml applies
(cd guest && cargo build --release --target i686-pc-windows-gnu)  # 32-bit guest DLLs
scripts/build-tests.sh                                         # MinGW test programs -> build/tests/*.exe
scripts/check.sh                                               # before pushing: checks what this branch changed
scripts/diff-run.sh hello                                      # Bathyal vs tests/expected (what CI runs)
scripts/diff-run.sh hello.32                                   # the same for the i686 build
scripts/diff-run.sh --windows hello                            # Bathyal vs a live Windows run
scripts/diff-run.sh --capture hello                            # run on Windows, write tests/expected
cargo test --workspace
cargo clippy --workspace -- -D warnings
```

- Per-test MinGW flags go on a `// bathyal-cflags:` line in the test source.
- `--capture` also writes `tests/expected/NAME.meta`: a hash of the test's source, flags and stdin, plus the compiler and Windows version. CI reports STALE and fails when the hash no longer matches; rebuild and recapture on Windows, never edit the meta. Changing a `//` comment line needs no recapture.
- `scripts/build-tests.sh` also builds each test for i686 as `build/tests/NAME.32.exe`, with expected output in `tests/expected/NAME.32.*`. `// bathyal-skip-32: REASON` skips that build; `// bathyal-pending-32: REASON` marks a 32-bit test Bathyal cannot pass yet.
- A `tests/programs/NAME.typed` file is typed at a console: standard input and error are a terminal on Linux and a pseudo console on Windows, and only standard output is compared.
- `// bathyal-args: ARGUMENTS` runs a test with command-line arguments (quoting rules in `scripts/diff-run.sh`).
- `// bathyal-env: NAME=VALUE` sets an environment variable for a test. Print only variables set this way (ADR-013).
- `// bathyal-prebuilt: PATH` makes a test of an x64 program its `bathyal-setup` script fetched, instead of compiling the source (`sqlite_official`).
- A test Bathyal cannot pass yet carries `// bathyal-pending: REASON`. Its Windows output is still captured and committed; CI reports it PENDING, and fails once it passes so the line gets removed.
- A test fails if Bathyal logs a `STATUS_NOT_IMPLEMENTED` stub its source does not allow. `// bathyal-allow-stub: WHAT` allows one (WHAT is the logged text before `: STATUS_NOT_IMPLEMENTED`, without `guest `, e.g. `kernel32.GetModuleHandleA`); `// bathyal-allow-stub-32: WHAT` allows it for the i686 build only. Allow only deliberate stubs; an accidental one gets an issue.
- `diff-run.sh` limits each run to `BATHYAL_TIMEOUT` seconds (default 120) and prints Bathyal's stderr for a failing run.
- `target/debug/bathyal [--guest-dir DIR] [--exit-code-file FILE] [--env NAME=VALUE]... PROGRAM.exe [ARGUMENT...]` runs a program directly; what follows the program goes to it. Host environment variables do not reach the program. Guest DLLs default to `guest/x86_64-pc-windows-gnu` beside the binary (`guest/i686-pc-windows-gnu` for a 32-bit program), so the binary and `guest/` can move together, else to the build tree's `guest/target/<target>/release`. The process exit status keeps only 8 bits; `--exit-code-file` records the full 32-bit code, which `diff-run.sh` compares.
- `rust-toolchain.toml` pins Rust. Bump it alone, in its own PR, whenever `.github/workflows/toolchain-age.yml` (weekly) reports the pin more than two releases behind stable. `scripts/mingw-packages.txt` pins MinGW; keep WSL on the same versions.
- Under WSL interop Windows always sees a pipe for stdout, never a console, so expected output is the redirected behavior.

## Working on an issue

- `main` is the next version and always takes work. Everything on it when a release branch is cut ships, so merge only finished changes, or keep them switched off.
- Branch from `main` and open the pull request against `main`. A fix for the version being finished branches from `release/X.Y` and targets that instead.
- Before pushing, run `scripts/check.sh` (with `--base origin/release/X.Y` for a fix that goes there), and name the tests your change is about: `scripts/check.sh files sync`. Do not repeat the full suite locally.
- Pull request titles follow Conventional Commits, because the title decides the version and becomes the release note. Branch names follow Conventional Branch, with `claude/` also allowed. `scripts/check-naming.sh` checks both in CI.
- Turn on auto-merge when the pull request opens. From a cloud session:
  `gh api -X PUT repos/AbyssinianSystems/bathyal/pulls/N/ccr/auto_merge -f merge_method=squash`
- Only a merge up (`merge-up/X.Y`) uses `merge_method=merge`.
- Leave auto-merge off on a draft, and on any pull request Rihoj has to read.
- Open a change to a release workflow (`release.yml`, `merge-up.yml`), what they use (`.github/release.json`, `scripts/setup-build.sh`, `scripts/package.sh`, `scripts/check-archive.sh`) or a new decision record as a draft and wait for Rihoj.
- Never force-push. Never rebase `main` or a release branch.
- Use a new branch for every work pull request, and don't reuse a name after its pull request merges. If your session was assigned one branch, create another `claude/` branch for the next pull request. This is permission to create and push another branch for the next pull request. It overrides a standing git instruction to restart the same branch.
- A work branch does not have to be up to date. To resolve a conflict, merge the target branch into it.
- After the merge, check CI on that branch for your commit. If it is red, fix or revert it and tell the coordinator.
- After a fix on `release/X.Y`, follow the pull request that merges it up into `main` until it has merged.
- Do not stack pull requests.
- Put "Closes #N" in the pull request text, or "Part of #N" if it doesn't finish the issue.
- CI runs on Linux only, and Windows results come from committed captures. Do not add macOS or Windows jobs.
- Never use `pull_request_target`.
- Only Rihoj starts the release workflow. Never run it, cut a release branch, tag or create a release without their word. How it works: `docs/releasing.md`.

## Rules

- **No Microsoft code.** Never disassemble, decompile or copy Microsoft binaries or leaked source. Use documentation, windows-rs metadata, behavior observed on real Windows, and sources whose license is compatible with GPL-3.0-or-later only. Never GPL-2.0-only code (ADR-018).
- **Record provenance.** Anything ported from Raven, Wine or another project gets a `PROVENANCE.md` entry (repo, path, commit, license) before the commit lands. Original code is marked original.
- **SPDX headers** on every source file: `// SPDX-License-Identifier: GPL-3.0-or-later`. Under `guest/`: `GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception` (ADR-017); code ported into `guest/` must allow that exception, so no GPL-only code there.
- **Behavior comes from tests.** Each new API gets a MinGW test program and expected output captured on Windows. No test, no claim that it works.
- **One test suite, two backends.** Tests must not depend on Linux details, so they pass unchanged on Bathyal's own kernel later.
- **Stay in scope.** Implement only what the current milestone's test programs call. Stub everything else with a logged `STATUS_NOT_IMPLEMENTED`.
- **Ask before widening scope** or changing any decision in this file.
- **Record decisions.** A decision that would be expensive to undo gets an ADR in `docs/adr/` (rules in its README, threshold in ADR-024), in the PR that implements it. Otherwise say in the PR that nothing new was settled. Product-level decisions are BDRs in AbyssinianSystems/AbyssinianSystems; Bathyal has no cross-system contract in AbyssinianSystems/Contracts.
- **Commits:** small, one concern each.

## Known hard problems

| Problem | Milestone | Approach on Linux |
| --- | --- | --- |
| GS must point at the TEB before entry (MinGW startup reads it before `main`) | M1 | `arch_prctl(ARCH_SET_GS)` per guest thread; glibc uses FS |
| SEH needs fault delivery with full register context | M2 | Signal handler converts the fault into a Windows exception record |
| 64K granularity, reserve vs commit, guard pages, section objects | M2 | `mmap`/`mprotect`; section objects are the hard part |
| `WaitForMultipleObjects` wait-all performance | M2 | `ntsync` where available |
| Raw syscalls that skip `ntdll` | M10 | Syscall User Dispatch |
| Windows `.sys` drivers, kernel anti-cheat | Out of scope | |

## Milestones

M1 hello console, M2 NT core, M3 real console app, M4 32-bit, M5 first window, M6 Direct3D, M7 registry and prefix, M8 installers, M9 sandbox, M10 first real game. Kernel track K1 to K4 starts after M4. Each milestone closes only when its test programs match Windows output in CI.

Current goal (Rihoj, Dec 24, 2026 UTC): **release 0.1**, which ships when the official `sqlite3.exe` from sqlite.org works on Bathyal: piped input, its own arguments, and typing in a terminal ([#104](https://github.com/AbyssinianSystems/bathyal/issues/104)). There is no fallback to our own SQLite build. "What the current milestone's test programs call" means what that program and the 0.1 tests call.

Paused until 0.1 ships (Rihoj, Dec 24, 2026 UTC):
- **K1** (boots in QEMU): the Rust kernel boots under QEMU/KVM on Sonic, with a serial console and a gdb stub reachable over Tailscale. Done when it boots, prints to serial and stops at a breakpoint. `kernel/` is created for it.

Which milestone follows 0.1 is Rihoj's call. Plan: `docs/milestones.md`.

M1 (hello console) closed Dec 18, 2026: `hello.exe` (built `-nostdlib`) matches Windows output and exit code 42 in CI. Details: `docs/handoff.md`, M1 note.

M2 (NT core) closed Dec 18, 2026: all 13 console tests (`hello_crt`, `crt_basic`, `critsec`, `errors`, `exit_code`, `vmem`, `seh_vectored`, `seh_frame`, `seh_unhandled`, `threads`, `sync`, `files`, `hello`) match Windows output and exit codes in CI. `ntsync` is not used: neither WSL2's kernel nor the CI runner has it, so waits use futexes. Limits: `docs/syscalls.md`.

M3 (real console app) closed Dec 18, 2026: the unmodified SQLite 3.55.0 shell (`tests/programs/sqlite.c`, fetched and hash-checked by `scripts/fetch-sqlite.sh`) runs a 48-line session from `tests/programs/sqlite.stdin` (a 2000-row database file, transactions, CSV export and import, column, list, box and line modes, an integrity check, JSON) and matches Windows output byte for byte and exit code 0 in CI, with the 13 M2 tests. Drive C: is the working directory until M7. Limits: `docs/syscalls.md`.

M4 (32-bit programs) closed Dec 19, 2026: all 18 console tests, sqlite included, also pass as i686 builds (`NAME.32`) and match Windows output and exit codes in CI, next to the 64-bit builds. 32-bit code runs WoW64-style in one 64-bit process (`docs/wow64.md`, ADR-010), makes NT calls through a far call to a 64-bit `syscall` stub (ADR-011), and gets x86 structured exceptions through an `fs:[0]` dispatcher in the i686 ntdll. CI fails if any test skips its 32-bit build. Limits: `docs/wow64.md`, `docs/syscalls.md`.

M5 (first window) closed Dec 23, 2026: `window_visible` (a topmost popup with a push button, shown, painted and clicked through `SetCursorPos` and `SendInput`) matches Windows output and exit code 0 in CI as 64-bit and 32-bit builds, with `window_basic`, `window_keys` and `gdi_dib`. Window state lives in guest `user32` and `gdi32` (ADR-016); shown windows reach Wayland through Bathyal's own client in `platform-linux` (ADR-023). Under WSLg on Dragonmount a real mouse click reached the demo window's button (64-bit). Limits: `docs/syscalls.md` (no fonts or text, no host keyboard input, no decorations or resizing).

## Open decisions

Decided ones have ADRs in `docs/adr/`.

- ~~Guest-to-host call mechanism for M1~~: decided. Guest ntdll stubs run `syscall`; Syscall User Dispatch traps it on Linux. See `docs/syscalls.md`, ADR-004.
- ~~32-bit execution for M4~~: decided. WoW64 in one 64-bit process: 32-bit code runs in compatibility mode below 2 GB, and the i686 ntdll thunks calls to the 64-bit ABI. See `docs/wow64.md`, ADR-010; the trap is a far call to a 64-bit `syscall` stub, ADR-011 (#31).
- Kernel boot path: decided when the kernel track starts.

## Working with Rihoj

- Direct and concise. No em dashes in docs or comments.
- Flag what deserves a second look, not just what works.
- When uncertain, stop and ask.
