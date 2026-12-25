// SPDX-License-Identifier: GPL-3.0-or-later
//! A program sees the host's time zone: from Linux's `TZ` and zone files, through the
//! platform and NT, to kernel32. The Windows comparison cannot cover this, because it
//! must not depend on the machine. Needs MinGW and the guest DLLs
//! (`cd guest && cargo build --release`).

use std::path::Path;
use std::process::Command;

fn run(exe: &Path, tz: &str) -> (String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_bathyal")).arg(exe).env("TZ", tz).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap().replace('\r', "");
    let (stdout, stderr) = (text(output.stdout), text(output.stderr));
    assert!(output.status.success(), "TZ={tz}: {}\n{stderr}", output.status);
    (stdout, stderr)
}

#[test]
fn a_program_sees_the_hosts_zone_and_its_daylight_time() {
    let exe = Path::new(env!("CARGO_TARGET_TMPDIR")).join("host_zone.exe");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/host_zone.c");
    let built = Command::new("x86_64-w64-mingw32-gcc").arg("-o").arg(&exe).arg(source).status().expect("MinGW");
    assert!(built.success());

    for (tz, want) in [
        ("America/Denver", "1 420 -60\n05:00\n06:00\n"),
        ("Australia/Sydney", "1 -600 -60\n23:00\n22:00\n"),
        ("Asia/Kolkata", "1 -330 0\n17:30\n17:30\n"),
        ("MST7MDT,M3.2.0,M11.1.0", "1 420 -60\n05:00\n06:00\n"),
        ("", "1 0 0\n12:00\n12:00\n"),
    ] {
        assert_eq!(run(&exe, tz), (want.into(), String::new()), "TZ={tz}");
    }

    let (stdout, stderr) = run(&exe, "No/Such_Zone");
    assert_eq!(stdout, "1 0 0\n12:00\n12:00\n");
    assert!(stderr.contains("cannot read the time zone No/Such_Zone; using UTC"), "{stderr}");
}
