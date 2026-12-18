// SPDX-License-Identifier: GPL-3.0-or-later
//! `bathyal`: run a Windows PE program on Linux.
//!
//! Usage: `bathyal [--guest-dir DIR] PROGRAM.exe`
//!
//! Bathyal's own DLLs (ntdll.dll, kernel32.dll, ...) are read from `--guest-dir`, else
//! `$BATHYAL_GUEST_DIR`, else the guest workspace's release build directory.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use platform_linux::LinuxPlatform;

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

fn default_guest_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../guest/target/x86_64-pc-windows-gnu/release")
}

fn usage() -> ExitCode {
    eprintln!("usage: bathyal [--guest-dir DIR] PROGRAM.exe");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut guest_dir = std::env::var_os("BATHYAL_GUEST_DIR").map(PathBuf::from);
    let mut program = None;
    while let Some(arg) = args.next() {
        if arg == "--guest-dir" {
            match args.next() {
                Some(dir) => guest_dir = Some(dir.into()),
                None => return usage(),
            }
        } else if program.is_none() {
            program = Some(PathBuf::from(arg));
        } else {
            return usage();
        }
    }
    let Some(program) = program else { return usage() };
    let guest_dir = guest_dir.unwrap_or_else(default_guest_dir);

    let exe = match std::fs::read(&program) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("bathyal: {}: {e}", program.display());
            return ExitCode::from(2);
        }
    };
    let name = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();

    let platform: &'static LinuxPlatform = Box::leak(Box::default());
    let source = GuestDir(guest_dir);
    match nt::start(platform, &name, &exe, &source) {
        Ok(never) => match never {},
        Err(e) => {
            eprintln!("bathyal: {}: {e}", program.display());
            // Windows reports a failed load as the NTSTATUS; Linux keeps the low 8 bits.
            ExitCode::from(e.status() as u8)
        }
    }
}
