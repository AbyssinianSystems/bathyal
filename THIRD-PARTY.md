# Third-party code in Bathyal's binaries

The `bathyal` binary and the guest DLLs statically include the code below. Ship this file and the license texts in `LICENSES/` with every binary distribution. `scripts/check-third-party.sh` fails CI when a crate in either `Cargo.lock`, or the pinned Rust toolchain, is missing here at its exact version.

| Crate | Version | In | License | Copyright |
| --- | --- | --- | --- | --- |
| Rust `core`, `alloc`, `std` | 1.100.1 | `bathyal` (`std`); guest DLLs (`core`, `alloc`) | MIT OR Apache-2.0 | The Rust Project Contributors |
| Rust `compiler_builtins` | 1.100.1 | `bathyal`, guest DLLs | MIT OR Apache-2.0; parts from LLVM compiler-rt under Apache-2.0 WITH LLVM-exception | The Rust Project Contributors; the LLVM Project contributors |
| `libc` | 0.2.191 | `bathyal` | MIT OR Apache-2.0 | The Rust Project Developers |
| `windows-sys` | 0.101.0 | `bathyal` (types only); guest DLLs | MIT OR Apache-2.0 | Microsoft Corporation |
| `windows-link` | 0.101.0 | `bathyal`, guest DLLs (via `windows-sys`) | MIT OR Apache-2.0 | Microsoft Corporation |

Bathyal takes each MIT OR Apache-2.0 crate under MIT. MIT requires the copyright line above and the permission notice in `LICENSES/MIT.txt` (with `<year> <copyright holders>` read as the line above) in every copy. LLVM compiler-rt code is under `LICENSES/Apache-2.0.txt` with `LICENSES/LLVM-exception.txt`, which waives Apache-2.0's notice requirement for object code compiled into a binary.

`scripts/check-guest-links.sh` keeps MinGW libraries (libgcc, libmingwex, winpthreads) out of the guest DLLs, so they need no entry. The `bathyal` binary links glibc dynamically (LGPL-2.1-or-later); glibc is not shipped with it.

The SQLite amalgamation is compiled into a test program only and is not part of any binary distribution; see `PROVENANCE.md`.
