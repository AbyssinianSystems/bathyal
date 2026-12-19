// SPDX-License-Identifier: GPL-3.0-or-later
//! `bathyal`: run a Windows PE program on Linux.
//!
//! Usage: `bathyal [--guest-dir DIR] [--exit-code-file FILE] PROGRAM.exe`
//!
//! The process exit status is the low 8 bits of the Windows exit code, which is all
//! Linux keeps. `--exit-code-file` also writes the full 32-bit code to FILE in decimal.
//!
//! Bathyal's own DLLs (ntdll.dll, kernel32.dll, ...) are read from `--guest-dir`, else
//! `$BATHYAL_GUEST_DIR`, else the guest workspace's release build directory for the
//! program's machine: x86_64 for a 64-bit program, i686 for a 32-bit one.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use platform::Platform;
use platform_linux::{escape_controls, LinuxPlatform};

struct GuestDir(PathBuf);

impl nt::ImageSource for GuestDir {
    fn system_dll(&self, name: &str) -> Option<Vec<u8>> {
        // Only plain file names: an import name must not escape the directory.
        if name.contains(['/', '\\']) || name.starts_with('.') {
            return None;
        }
        std::fs::read(self.0.join(name)).ok()
    }
}

fn default_guest_dir(exe: &[u8]) -> PathBuf {
    let target = match nt::machine(exe) {
        Ok(nt::Machine::I386) => "i686-pc-windows-gnu",
        _ => "x86_64-pc-windows-gnu",
    };
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../guest/target").join(target).join("release")
}

fn usage() -> ExitCode {
    eprintln!("usage: bathyal [--guest-dir DIR] [--exit-code-file FILE] PROGRAM.exe");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut guest_dir = std::env::var_os("BATHYAL_GUEST_DIR").map(PathBuf::from);
    let mut exit_code_file = None;
    let mut program = None;
    while let Some(arg) = args.next() {
        if arg == "--guest-dir" || arg == "--exit-code-file" {
            let Some(value) = args.next() else { return usage() };
            if arg == "--guest-dir" {
                guest_dir = Some(value.into());
            } else {
                exit_code_file = Some(PathBuf::from(value));
            }
        } else if program.is_none() {
            program = Some(PathBuf::from(arg));
        } else {
            return usage();
        }
    }
    let Some(program) = program else { return usage() };

    let platform = match exit_code_file {
        None => LinuxPlatform::default(),
        Some(path) => match std::fs::File::create(&path) {
            Ok(file) => LinuxPlatform::with_exit_code_file(file),
            Err(e) => {
                eprintln!("bathyal: {}", escape_controls(&format!("{}: {e}", path.display())));
                return ExitCode::from(2);
            }
        },
    };
    let platform: &'static LinuxPlatform = Box::leak(Box::new(platform));

    let exe = match std::fs::read(&program) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("bathyal: {}", escape_controls(&format!("{}: {e}", program.display())));
            return ExitCode::from(2);
        }
    };
    let name = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let guest_dir = guest_dir.unwrap_or_else(|| default_guest_dir(&exe));

    let source = GuestDir(guest_dir);
    match nt::start(platform, &name, &exe, &source) {
        Ok(never) => match never {},
        Err(e) => {
            // Names in the error come from the PE file: escape them.
            eprintln!("bathyal: {}", escape_controls(&format!("{}: {e}", program.display())));
            // Windows reports a failed load as its NTSTATUS.
            platform.exit(e.status())
        }
    }
}
