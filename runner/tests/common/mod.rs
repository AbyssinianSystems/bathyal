// SPDX-License-Identifier: GPL-3.0-or-later
//! For tests that build a C program beside them and run it with `bathyal`. They need
//! MinGW. They build the guest DLLs themselves, in a target directory of their own, so
//! `cargo test` works in a fresh checkout and leaves guest/target alone.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A kind of program: 64-bit or 32-bit.
pub struct Kind {
    gcc: &'static str,
    target: &'static str,
}

pub const X64: Kind = Kind { gcc: "x86_64-w64-mingw32-gcc", target: "x86_64-pc-windows-gnu" };
// Not every test has a 32-bit program.
#[allow(dead_code)]
pub const X86: Kind = Kind { gcc: "i686-w64-mingw32-gcc", target: "i686-pc-windows-gnu" };

/// Compile `tests/NAME.c` and the guest DLLs: a `bathyal` command that runs it.
pub fn program(name: &str, kind: &Kind) -> impl Fn() -> Command {
    let runner = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let exe = work.join(format!("{name}-{}.exe", kind.target));
    succeed(Command::new(kind.gcc).arg("-o").arg(&exe).arg(runner.join(format!("tests/{name}.c"))));

    // From guest/, so its .cargo/config.toml applies.
    let target = work.join("guest");
    let build = ["build", "--release", "--locked", "--target", kind.target, "--target-dir"];
    succeed(Command::new(env!("CARGO")).args(build).arg(&target).current_dir(runner.join("../guest")));
    let dlls: PathBuf = target.join(kind.target).join("release");
    move || {
        let mut bathyal = Command::new(env!("CARGO_BIN_EXE_bathyal"));
        bathyal.arg("--guest-dir").arg(&dlls).arg(&exe);
        bathyal
    }
}

fn succeed(command: &mut Command) {
    let status = command.status().unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(status.success(), "{command:?}: {status}");
}

/// Run the program to a successful end: its output, without carriage returns, and
/// Bathyal's log.
pub fn run(bathyal: &mut Command) -> (String, String) {
    let output = bathyal.output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap().replace('\r', "");
    let (stdout, stderr) = (text(output.stdout), text(output.stderr));
    assert!(output.status.success(), "{bathyal:?}: {}\n{stdout}{stderr}", output.status);
    (stdout, stderr)
}
