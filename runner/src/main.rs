// SPDX-License-Identifier: GPL-3.0-or-later
//! `bathyal`: run a Windows PE program on Linux.
//!
//! Usage: `bathyal [--guest-dir DIR] [--exit-code-file FILE] [--env NAME=VALUE]... [--] PROGRAM.exe [ARGUMENT...]`
//!
//! Everything after the program is passed to it, options included.
//!
//! The process exit status is the low 8 bits of the Windows exit code, which is all
//! Linux keeps. `--exit-code-file` also writes the full 32-bit code to FILE in decimal.
//!
//! Bathyal's own DLLs (ntdll.dll, kernel32.dll, ...) are read from `--guest-dir`, else
//! `$BATHYAL_GUEST_DIR`, else a directory for the program's machine (x86_64 for a
//! 64-bit program, i686 for a 32-bit one) found from where this binary is:
//! `guest/<target>` beside it, so the two can move together, else the build tree's
//! `guest/target/<target>/release`. A guest directory every user can write to is
//! refused: its DLLs run in every program.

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

/// The directory of guest DLLs for `exe`'s machine, for the bathyal binary at `me`.
fn default_guest_dir(me: &Path, exe: &[u8]) -> Result<PathBuf, String> {
    let target = match nt::machine(exe) {
        Ok(nt::Machine::I386) => "i686-pc-windows-gnu",
        _ => "x86_64-pc-windows-gnu",
    };
    let beside = me.parent().ok_or("cannot find the directory of the bathyal binary")?.join("guest").join(target);
    if beside.is_dir() {
        return Ok(beside);
    }
    // target/<profile>/bathyal -> the workspace root.
    let build = me.ancestors().nth(3).map(|root| root.join("guest/target").join(target).join("release"));
    if let Some(build) = build.filter(|dir| dir.is_dir()) {
        return Ok(build);
    }
    Err(format!("cannot find Bathyal's DLLs: no directory {}. Keep guest/ beside the bathyal binary, or pass --guest-dir", beside.display()))
}

/// [`default_guest_dir`] for this binary, wherever it is now. Symbolic links to it are
/// followed, so a link on PATH works.
fn find_guest_dir(exe: &[u8]) -> Result<PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| format!("cannot find the bathyal binary: {e}"))?;
    default_guest_dir(&me, exe)
}

/// Refuse a guest directory, or an ancestor up to the root, that every user can
/// write to (a sticky ancestor such as /tmp excepted, as others cannot replace its
/// entries). Group write is allowed: Ubuntu's per-user groups make it the default.
fn check_guest_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = dir.canonicalize().map_err(|e| format!("guest directory {}: {e}", dir.display()))?;
    for d in dir.ancestors() {
        let m = std::fs::metadata(d).map_err(|e| format!("guest directory {}: {e}", d.display()))?;
        let mode = m.permissions().mode();
        let sticky = mode & 0o1000 != 0;
        if mode & 0o002 != 0 && !(sticky && d != dir) {
            return Err(format!("guest directory {} is writable by every user; refusing to load DLLs from it", d.display()));
        }
    }
    Ok(())
}

const USAGE: &str = "usage: bathyal [--guest-dir DIR] [--exit-code-file FILE] [--env NAME=VALUE]... [--] PROGRAM.exe [ARGUMENT...]";

const HELP: &str = "
Run a Windows program. Arguments after it are passed to it.

  --guest-dir DIR        read Bathyal's DLLs from DIR, not from guest/ beside bathyal
  --exit-code-file FILE  write the program's full 32-bit exit code to FILE
  --env NAME=VALUE       set an environment variable; Linux's own are not passed on
  --help                 print this help
  --version              print the version";

/// What every program finds in its environment (ADR-013). TEMP is the root of drive
/// C:, the host working directory, because no other directory is sure to exist.
const DEFAULT_ENVIRONMENT: [(&str, &str); 3] = [("PATH", "C:\\Windows\\System32;C:\\Windows"), ("SystemRoot", "C:\\Windows"), ("TEMP", "C:\\")];

/// The program's environment: the defaults and the `--env` settings, where the last
/// one of a name wins, whatever its case. Sorted by name, as Windows does. Nothing
/// comes from the host's environment.
fn environment(settings: &[(String, String)]) -> Vec<String> {
    let mut variables = std::collections::BTreeMap::new();
    let defaults = DEFAULT_ENVIRONMENT.iter().map(|&(name, value)| (name, value));
    for (name, value) in defaults.chain(settings.iter().map(|(n, v)| (n.as_str(), v.as_str()))) {
        variables.insert(name.to_ascii_uppercase(), format!("{name}={value}"));
    }
    variables.into_values().collect()
}

/// Write `code` in decimal to the `--exit-code-file`.
fn record_exit_code(mut file: &std::fs::File, code: u32) {
    use std::io::Write;
    if let Err(e) = file.write_all(format!("{code}\n").as_bytes()) {
        // Not eprintln, which panics when standard error is gone.
        let _ = writeln!(std::io::stderr(), "bathyal: cannot record exit code {code}: {e}");
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

/// Print for `--help` and `--version`; a closed pipe is a failure, not a panic.
fn print(text: &str) -> ExitCode {
    use std::io::Write;
    if writeln!(std::io::stdout(), "{text}").is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut guest_dir = std::env::var_os("BATHYAL_GUEST_DIR").map(PathBuf::from);
    let mut exit_code_file = None;
    let mut program = None;
    let mut settings = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--guest-dir" || arg == "--exit-code-file" {
            let Some(value) = args.next() else { return usage() };
            if arg == "--guest-dir" {
                guest_dir = Some(value.into());
            } else {
                exit_code_file = Some(PathBuf::from(value));
            }
        } else if arg == "--env" {
            let setting = args.next().and_then(|s| s.into_string().ok());
            match setting.as_deref().and_then(|s| s.split_once('=')) {
                Some((name, value)) if !name.is_empty() => settings.push((name.to_string(), value.to_string())),
                _ => {
                    eprintln!("bathyal: --env needs NAME=VALUE in UTF-8");
                    return usage();
                }
            }
        } else if arg == "--help" {
            return print(&format!("{USAGE}\n{HELP}"));
        } else if arg == "--version" {
            return print(concat!("bathyal ", env!("CARGO_PKG_VERSION")));
        } else if arg == "--" {
            program = args.next().map(PathBuf::from);
            break;
        } else if arg.as_encoded_bytes().starts_with(b"-") {
            eprintln!("bathyal: unknown option {}", escape_controls(&arg.to_string_lossy()));
            return usage();
        } else {
            program = Some(PathBuf::from(arg));
            break;
        }
    }
    let Some(program) = program else { return usage() };
    // Windows arguments are UTF-16: bytes that are not UTF-8 have no equivalent.
    let arguments: Vec<String> = match args.map(|a| a.into_string()).collect() {
        Ok(arguments) => arguments,
        Err(bad) => {
            eprintln!("bathyal: argument is not valid UTF-8: {}", escape_controls(&bad.to_string_lossy()));
            return ExitCode::from(2);
        }
    };

    if let Some(path) = exit_code_file {
        match std::fs::File::create(&path) {
            Ok(file) => platform_linux::on_exit(move |code| record_exit_code(&file, code)),
            Err(e) => {
                eprintln!("bathyal: {}", escape_controls(&format!("{}: {e}", path.display())));
                return ExitCode::from(2);
            }
        }
    }
    let platform: &'static LinuxPlatform = Box::leak(Box::default());

    let exe = match std::fs::read(&program) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("bathyal: {}", escape_controls(&format!("{}: {e}", program.display())));
            return ExitCode::from(2);
        }
    };
    let name = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let guest_dir = match guest_dir.map_or_else(|| find_guest_dir(&exe), Ok) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("bathyal: {}", escape_controls(&e));
            return ExitCode::from(2);
        }
    };
    if let Err(e) = check_guest_dir(&guest_dir) {
        eprintln!("bathyal: {}", escape_controls(&e));
        return ExitCode::from(2);
    }

    let source = GuestDir(guest_dir);
    match nt::start(platform, &name, &arguments, &environment(&settings), &exe, &source) {
        Ok(never) => match never {},
        Err(e) => {
            // Names in the error come from the PE file: escape them.
            eprintln!("bathyal: {}", escape_controls(&format!("{}: {e}", program.display())));
            // Windows reports a failed load as its NTSTATUS.
            platform.exit(e.status())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    #[test]
    fn no_host_variable_reaches_the_program() {
        // Cargo sets this one for every test it runs.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert_eq!(environment(&[]), ["PATH=C:\\Windows\\System32;C:\\Windows", "SystemRoot=C:\\Windows", "TEMP=C:\\"]);
    }

    #[test]
    fn settings_replace_defaults_whatever_their_case_and_sort_by_name() {
        let got = environment(&[set("temp", "C:\\t"), set("b", "1"), set("A", "x=y"), set("B", "2")]);
        assert_eq!(got, ["A=x=y", "B=2", "PATH=C:\\Windows\\System32;C:\\Windows", "SystemRoot=C:\\Windows", "temp=C:\\t"]);
    }

    /// An empty directory of this test's own, removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("bathyal-runner-{name}-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn dir(&self, path: &str) -> PathBuf {
            let dir = self.0.join(path);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dlls_beside_the_binary_come_before_the_build_tree() {
        let t = TempDir::new("beside");
        let me = t.dir("target/debug").join("bathyal");
        let build = t.dir("guest/target/x86_64-pc-windows-gnu/release");
        assert_eq!(default_guest_dir(&me, b""), Ok(build));
        let beside = t.dir("target/debug/guest/x86_64-pc-windows-gnu");
        assert_eq!(default_guest_dir(&me, b""), Ok(beside));
    }

    #[test]
    fn missing_dlls_are_reported_with_where_they_belong() {
        let t = TempDir::new("missing");
        let e = default_guest_dir(&t.0.join("bathyal"), b"").unwrap_err();
        assert!(e.contains(&t.0.join("guest/x86_64-pc-windows-gnu").display().to_string()), "{e}");
    }
}
