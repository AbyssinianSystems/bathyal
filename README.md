# Bathyal

Bathyal is a Rust runtime that runs unmodified Windows PE programs by acting as the Windows NT kernel and its core services. Guest code runs natively on the CPU; every system call it makes is answered by Bathyal. It runs on Linux first and on its own Rust kernel later.

Status: working toward release 0.1, which ships when the official `sqlite3.exe` from sqlite.org works on Bathyal. Milestones M1 to M5 are closed, and the kernel track is paused until then. See [docs/milestones.md](docs/milestones.md).

**Bathyal is not a sandbox yet.** A Windows program run under Bathyal has the same rights as any Linux program you run: it can read and change your files and use the network. Isolation arrives in M9. See [docs/security.md](docs/security.md).

## Layout

```
platform/        platform trait: the only interface the NT personality uses
platform-linux/  Linux userspace backend
nt/              NT personality: PE loader, object manager, NT system calls
runner/          Linux binary wiring nt/ to platform-linux/
guest/           Bathyal's own PE DLLs (ntdll, kernel32, msvcrt, user32, gdi32), built for x86_64-pc-windows-gnu
tests/programs/  C test programs, built with MinGW-w64
tests/expected/  stdout and exit codes captured on real Windows
scripts/         build and diff harness
```

## Building

Requires Rust (with the `x86_64-pc-windows-gnu` target) and MinGW-w64.

```sh
rustup target add x86_64-pc-windows-gnu
cargo build --workspace                       # host crates
(cd guest && cargo build --release)           # guest DLLs (run from guest/ for its .cargo/config.toml)
scripts/build-tests.sh                        # MinGW test programs
scripts/diff-run.sh hello                     # run on Bathyal, diff against tests/expected
target/debug/bathyal PROGRAM.exe [ARGUMENT...]  # run a program (see --help)
```

## How guest code reaches Bathyal

Guest `kernel32.dll` calls guest `ntdll.dll`, whose `Nt*` stubs execute a real `syscall` instruction with a Bathyal system call number in `eax`, using the Windows x64 convention (`r10`, `rdx`, `r8`, `r9`, then the stack). On Linux, Syscall User Dispatch turns that instruction into `SIGSYS`; the handler hands the call to `nt/` and writes the NTSTATUS back into `rax`. See [docs/syscalls.md](docs/syscalls.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) and [PROVENANCE.md](PROVENANCE.md).

The guest DLLs under `guest/` add an exception: Windows programs that load them can be run and conveyed with them under their own terms. The DLLs themselves stay GPL. See [LICENSES/AdditionRef-Bathyal-guest-exception.txt](LICENSES/AdditionRef-Bathyal-guest-exception.txt) and [ADR-017](docs/adr/ADR-017-guest-dll-exception.md).
