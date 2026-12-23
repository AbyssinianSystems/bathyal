// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Bathyal's guest `msvcrt.dll`, written from the documented C runtime behavior.
//! Only what test programs call is implemented; everything else is a stub that logs
//! on the host. The imports listed are those of a default MinGW-w64 build.

#![no_std]
#![allow(non_snake_case, non_upper_case_globals)]

use core::ffi::c_void;
use core::ptr;

use windows_sys::Win32::System::Threading::TEB;

#[path = "../../rt.rs"]
mod rt;

#[path = "../../mem.rs"]
#[macro_use]
mod mem;
mem_exports!();

mod heap;
mod misc;
mod printf;
mod stdio;
mod string;

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn BathyalNotImplemented(name: *const u8, len: usize) -> i32;
}

#[cfg_attr(target_arch = "x86", link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
}

fn not_implemented(name: &str) {
    // SAFETY: plain ntdll call with a valid string.
    unsafe { BathyalNotImplemented(name.as_ptr(), name.len()) };
}

type Handler = Option<unsafe extern "C" fn()>;

// ---- data exports ----

#[unsafe(no_mangle)]
pub static mut _commode: i32 = 0;

#[unsafe(no_mangle)]
pub static mut _fmode: i32 = 0;

/// Where `_commode` and `_fmode` live, for 32-bit programs, which find them
/// through these instead of importing the data.
#[unsafe(no_mangle)]
pub extern "C" fn __p__commode() -> *mut i32 {
    &raw mut _commode
}

#[unsafe(no_mangle)]
pub extern "C" fn __p__fmode() -> *mut i32 {
    &raw mut _fmode
}

#[unsafe(no_mangle)]
pub static mut __initenv: *mut *mut u8 = ptr::null_mut();

// ---- startup ----

/// Console (1) or GUI (2) application, as the startup code declares it.
static mut APP_TYPE: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __set_app_type(app_type: i32) {
    // SAFETY: written once during startup.
    unsafe { APP_TYPE = app_type };
}

/// The process command line from the PEB, as UTF-16 code units.
fn command_line() -> &'static [u16] {
    // SAFETY: Bathyal builds the TEB, PEB and process parameters before guest code
    // runs.
    unsafe {
        let teb = rt::teb() as *const TEB;
        let line = &(*(*(*teb).ProcessEnvironmentBlock).ProcessParameters).CommandLine;
        if line.Buffer.is_null() { &[] } else { core::slice::from_raw_parts(line.Buffer, line.Length as usize / 2) }
    }
}

/// Split a command line into arguments with the documented Microsoft C rules:
/// whitespace separates arguments; double quotes group; 2n backslashes before a
/// quote give n backslashes and the quote delimits; 2n+1 give n backslashes and a
/// literal quote; other backslashes are literal. argv[0] ends at the first
/// unquoted whitespace, with quotes removed and backslashes kept as they are.
/// Non-ASCII characters become '?' until code pages exist.
/// Returns argument boundaries into `out` (NUL-separated) and the argument count.
fn split_args(line: &[u16], out: &mut [u8]) -> Option<(usize, usize)> {
    let mut len = 0;
    let mut push = |b: u8, len: &mut usize| -> Option<()> {
        *out.get_mut(*len)? = b;
        *len += 1;
        Some(())
    };
    let narrow = |c: u16| if c < 0x80 { c as u8 } else { b'?' };
    let is_space = |c: u16| c == u16::from(b' ') || c == u16::from(b'\t');
    let quote = u16::from(b'"');
    let backslash = u16::from(b'\\');
    let mut i = 0;
    let mut argc = 0;

    // argv[0]: the program name.
    let mut in_quotes = false;
    while i < line.len() && (in_quotes || !is_space(line[i])) {
        if line[i] == quote {
            in_quotes = !in_quotes;
        } else {
            push(narrow(line[i]), &mut len)?;
        }
        i += 1;
    }
    push(0, &mut len)?;
    argc += 1;

    loop {
        while i < line.len() && is_space(line[i]) {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        in_quotes = false;
        while i < line.len() && (in_quotes || !is_space(line[i])) {
            let mut slashes = 0;
            while i < line.len() && line[i] == backslash {
                slashes += 1;
                i += 1;
            }
            if i < line.len() && line[i] == quote {
                for _ in 0..slashes / 2 {
                    push(b'\\', &mut len)?;
                }
                if slashes % 2 == 1 {
                    push(b'"', &mut len)?;
                } else if in_quotes && i + 1 < line.len() && line[i + 1] == quote {
                    // "" inside quotes is a literal quote.
                    push(b'"', &mut len)?;
                    i += 1;
                } else {
                    in_quotes = !in_quotes;
                }
                i += 1;
            } else {
                for _ in 0..slashes {
                    push(b'\\', &mut len)?;
                }
                if i < line.len() && (in_quotes || !is_space(line[i])) {
                    push(narrow(line[i]), &mut len)?;
                    i += 1;
                }
            }
        }
        push(0, &mut len)?;
        argc += 1;
    }
    Some((argc, len))
}

/// An empty environment block until environment variables exist.
static mut EMPTY_ENV: [*mut u8; 1] = [ptr::null_mut()];

/// Fill argc, argv and envp for main. Wildcard expansion is not supported.
///
/// # Safety
/// The out pointers must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __getmainargs(argc: *mut i32, argv: *mut *mut *mut u8, env: *mut *mut *mut u8, expand: i32, _startup: *mut c_void) -> i32 {
    if expand != 0 {
        not_implemented("msvcrt.__getmainargs (wildcard expansion)");
    }
    let line = command_line();
    // Arguments never take more bytes than the command line has units, plus one
    // NUL each and room for an empty argv[0].
    let capacity = line.len() * 2 + 2;
    // SAFETY: heap access; the strings and the argv array live for the process.
    unsafe {
        let strings = heap::alloc(capacity, false).cast::<u8>();
        if strings.is_null() {
            return -1;
        }
        let Some((count, _)) = split_args(line, core::slice::from_raw_parts_mut(strings, capacity)) else {
            return -1;
        };
        let vector = heap::alloc((count + 1) * core::mem::size_of::<*mut u8>(), false) as *mut *mut u8;
        if vector.is_null() {
            return -1;
        }
        let mut p = strings;
        for i in 0..count {
            *vector.add(i) = p;
            while *p != 0 {
                p = p.add(1);
            }
            p = p.add(1);
        }
        *vector.add(count) = ptr::null_mut();
        *argc = count as i32;
        *argv = vector;
        let envp = ptr::addr_of_mut!(EMPTY_ENV) as *mut *mut u8;
        *env = envp;
        __initenv = envp;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn __setusermatherr(_handler: *mut c_void) {
    not_implemented("msvcrt.__setusermatherr");
}

/// Call each non-null function pointer in `[start, end)`, in order.
///
/// # Safety
/// The range must hold valid function pointers or nulls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _initterm(start: *mut Handler, end: *mut Handler) {
    let mut p = start;
    while p < end {
        // SAFETY: caller-provided table.
        unsafe {
            if let Some(f) = *p {
                f();
            }
            p = p.add(1);
        }
    }
}

/// Functions registered with _onexit (and so atexit), run last-in first-out.
const MAX_ONEXIT: usize = 64;
static mut ONEXIT: [Handler; MAX_ONEXIT] = [None; MAX_ONEXIT];
static mut ONEXIT_COUNT: usize = 0;
/// The crate::misc lock that guards the table.
const ONEXIT_LOCK: i32 = 8;

/// Register `handler` to run at exit. Returns it, or null when the table is full.
#[unsafe(no_mangle)]
pub extern "C" fn _onexit(handler: Handler) -> Handler {
    misc::_lock(ONEXIT_LOCK);
    // SAFETY: the table changes only under ONEXIT_LOCK.
    let added = unsafe {
        let room = ONEXIT_COUNT < MAX_ONEXIT && handler.is_some();
        if room {
            ONEXIT[ONEXIT_COUNT] = handler;
            ONEXIT_COUNT += 1;
        }
        room
    };
    misc::_unlock(ONEXIT_LOCK);
    if added { handler } else { None }
}

/// Run the registered exit functions, newest first, then flush every stream,
/// without ending the process.
#[unsafe(no_mangle)]
pub extern "C" fn _cexit() {
    run_onexit();
    stdio::flush_all();
}

fn run_onexit() {
    // Each handler runs without the lock. A handler may register more; they run too.
    loop {
        misc::_lock(ONEXIT_LOCK);
        // SAFETY: the table changes only under ONEXIT_LOCK.
        let next = unsafe {
            if ONEXIT_COUNT == 0 {
                None
            } else {
                ONEXIT_COUNT -= 1;
                Some(ONEXIT[ONEXIT_COUNT])
            }
        };
        misc::_unlock(ONEXIT_LOCK);
        match next {
            // SAFETY: a function the program registered.
            Some(Some(f)) => unsafe { f() },
            Some(None) => {}
            None => break,
        }
    }
}

/// Run the exit functions, then end the process with `code`.
#[unsafe(no_mangle)]
pub extern "C" fn exit(code: i32) -> ! {
    _cexit();
    // SAFETY: kernel32 call.
    unsafe { ExitProcess(code as u32) }
}

#[unsafe(no_mangle)]
pub extern "C" fn _amsg_exit(_message: i32) -> ! {
    not_implemented("msvcrt._amsg_exit");
    // SAFETY: kernel32 call.
    unsafe { ExitProcess(255) }
}

#[unsafe(no_mangle)]
pub extern "C" fn abort() -> ! {
    not_implemented("msvcrt.abort");
    // SAFETY: kernel32 call.
    unsafe { ExitProcess(3) }
}

#[unsafe(no_mangle)]
pub extern "C" fn signal(_sig: i32, _handler: usize) -> usize {
    not_implemented("msvcrt.signal");
    usize::MAX // SIG_ERR
}


