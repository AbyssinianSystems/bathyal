// SPDX-License-Identifier: GPL-3.0-or-later
//! For tests that build a C program beside them and run it with `bathyal`. They need
//! MinGW and the guest DLLs (`cargo build --release` in guest/, for both targets).

use std::path::{Path, PathBuf};
use std::process::Command;

pub const GCC: &str = "x86_64-w64-mingw32-gcc";

/// Compile `tests/NAME.c` with `gcc`.
pub fn build(name: &str, gcc: &str) -> PathBuf {
    let exe = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{gcc}.exe"));
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/{name}.c"));
    let built = Command::new(gcc).arg("-o").arg(&exe).arg(source).status().expect("MinGW");
    assert!(built.success(), "{gcc} {name}.c");
    exe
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
