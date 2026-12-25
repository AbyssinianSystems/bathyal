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
guest/           Bathyal's own PE DLLs (ntdll, kernel32, msvcrt, user32, gdi32), built for x86_64 and i686 Windows
tests/programs/  C test programs, built with MinGW-w64
tests/expected/  stdout and exit codes captured on real Windows
scripts/         build and diff harness
```

## Download and run sqlite3.exe

You need x86_64 Linux with kernel 5.11 or newer and glibc 2.34 or newer (Ubuntu 22.04, Debian 12). You do not need Wine or Windows.

1. Download `bathyal-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` and its `.sha256` file from [Releases](https://github.com/AbyssinianSystems/bathyal/releases). There is no release yet. Until 0.1 ships, [build the archive yourself](#building): `scripts/package.sh` writes both files to `target/dist/`, with `dev` where the names below have `vX.Y.Z`.
2. Check and unpack it, with your version in place of `vX.Y.Z`:

   ```sh
   sha256sum -c bathyal-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz.sha256
   tar -xzf bathyal-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz
   cd bathyal-vX.Y.Z-x86_64-unknown-linux-gnu
   ```

3. Get SQLite's official Windows tools, `sqlite-tools-win-x64-*.zip`, from [sqlite.org](https://www.sqlite.org/download.html). 3.55.0 is the version the tests run:

   ```sh
   curl -fLO https://www.sqlite.org/2026/sqlite-tools-win-x64-3550000.zip
   unzip sqlite-tools-win-x64-3550000.zip sqlite3.exe
   ```

4. Run it:

   ```sh
   ./bathyal sqlite3.exe                              # type statements, .quit to leave
   echo "select 6 * 7;" | ./bathyal sqlite3.exe       # piped input
   ./bathyal sqlite3.exe my.db "create table t(n)"    # arguments go to sqlite3.exe
   ```

Keep `guest/` beside `bathyal`: it holds the DLLs the program loads.

Bathyal also logs lines ending in `STATUS_NOT_IMPLEMENTED` to stderr. They name Windows functions it only stubs, and the commands above work despite them. Add `2>/dev/null` to hide them.

## Building

Requires Rust (`rust-toolchain.toml` pins the version) and MinGW-w64 (`scripts/mingw-packages.txt` lists the packages and versions CI uses).

```sh
rustup target add x86_64-pc-windows-gnu i686-pc-windows-gnu   # once
cargo build --workspace                                       # host crates (the bathyal binary)
(cd guest && cargo build --release)                           # guest DLLs (run from guest/ for its .cargo/config.toml)
(cd guest && cargo build --release --target i686-pc-windows-gnu)  # 32-bit guest DLLs
target/debug/bathyal PROGRAM.exe [ARGUMENT...]                # run a program (see --help)
scripts/package.sh                                            # release archive in target/dist/
```

## Testing

Every test program's output is compared with what real Windows printed.

```sh
scripts/build-tests.sh               # MinGW test programs
scripts/diff-run.sh hello            # one test on Bathyal, against tests/expected
scripts/diff-run.sh hello.32         # its 32-bit build
scripts/diff-run.sh --windows hello  # against a live Windows run (WSL only)
scripts/check.sh                     # before pushing: checks what the branch changed
cargo test --workspace
cargo clippy --workspace -- -D warnings
```

When a test's output or exit code differs from Windows in CI, the run's `test-failures` artifact holds the expected output, what Bathyal printed and its log.

## How guest code reaches Bathyal

Guest `kernel32.dll` calls guest `ntdll.dll`, whose `Nt*` stubs execute a real `syscall` instruction with a Bathyal system call number in `eax`, using the Windows x64 convention (`r10`, `rdx`, `r8`, `r9`, then the stack). On Linux, Syscall User Dispatch turns that instruction into `SIGSYS`; the handler hands the call to `nt/` and writes the NTSTATUS back into `rax`. See [docs/syscalls.md](docs/syscalls.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE) and [PROVENANCE.md](PROVENANCE.md).

The guest DLLs under `guest/` add an exception: Windows programs that load them can be run and conveyed with them under their own terms. The DLLs themselves stay GPL. See [LICENSES/AdditionRef-Bathyal-guest-exception.txt](LICENSES/AdditionRef-Bathyal-guest-exception.txt) and [ADR-017](docs/adr/ADR-017-guest-dll-exception.md).
