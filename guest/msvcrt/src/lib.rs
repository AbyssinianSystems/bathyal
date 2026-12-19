// SPDX-License-Identifier: GPL-3.0-or-later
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

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn BathyalNotImplemented(name: *const u8, len: usize) -> i32;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn ExitProcess(code: u32) -> !;
}

fn not_implemented(name: &str) {
    // SAFETY: plain ntdll call with a valid string.
    unsafe { BathyalNotImplemented(name.as_ptr(), name.len()) };
}

/// Opaque C runtime FILE.
#[repr(C)]
pub struct FILE {
    _private: [u8; 0],
}

type Handler = Option<unsafe extern "C" fn()>;

// ---- data exports ----

#[unsafe(no_mangle)]
pub static mut _commode: i32 = 0;

#[unsafe(no_mangle)]
pub static mut _fmode: i32 = 0;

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
    // runs; NT_TIB.Self (gs:[0x30]) is the TEB.
    unsafe {
        let teb: *const TEB;
        core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly, preserves_flags));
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

/// An empty environment block until environment variables exist (M2/M7).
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
        let strings = heap::alloc(capacity);
        if strings.is_null() {
            return -1;
        }
        let Some((count, _)) = split_args(line, core::slice::from_raw_parts_mut(strings, capacity)) else {
            return -1;
        };
        let vector = heap::alloc((count + 1) * core::mem::size_of::<*mut u8>()) as *mut *mut u8;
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

/// Register `handler` to run at exit. Returns it, or null when the table is full.
#[unsafe(no_mangle)]
pub extern "C" fn _onexit(handler: Handler) -> Handler {
    // SAFETY: one thread so far.
    unsafe {
        if ONEXIT_COUNT == MAX_ONEXIT || handler.is_none() {
            return None;
        }
        ONEXIT[ONEXIT_COUNT] = handler;
        ONEXIT_COUNT += 1;
    }
    handler
}

/// Run the registered exit functions, newest first, without ending the process.
#[unsafe(no_mangle)]
pub extern "C" fn _cexit() {
    // SAFETY: one thread so far. A handler may register more; they run too.
    unsafe {
        while ONEXIT_COUNT > 0 {
            ONEXIT_COUNT -= 1;
            if let Some(f) = ONEXIT[ONEXIT_COUNT] {
                f();
            }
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

#[unsafe(no_mangle)]
pub extern "C" fn __C_specific_handler(_record: *mut c_void, _frame: *mut c_void, _context: *mut c_void, _dispatcher: *mut c_void) -> i32 {
    not_implemented("msvcrt.__C_specific_handler");
    1 // ExceptionContinueSearch
}

// ---- memory and strings ----

/// Bathyal's C heap, until the NT heap (RtlAllocateHeap) exists: first-fit over a
/// free list, bump allocation from a fixed arena otherwise. Blocks are 16-byte
/// aligned, with a 16-byte header holding the block size. One thread so far, so no
/// locking yet.
mod heap {
    use core::ptr;

    const ARENA_SIZE: usize = 16 * 1024 * 1024;
    const ALIGN: usize = 16;
    const HEADER: usize = 16;

    #[repr(C, align(16))]
    struct Arena([u8; ARENA_SIZE]);

    static mut ARENA: Arena = Arena([0; ARENA_SIZE]);
    static mut NEXT: usize = 0;
    /// Free blocks: the first word of a free block's payload links to the next.
    static mut FREE: *mut u8 = ptr::null_mut();

    unsafe fn size_of_block(payload: *mut u8) -> usize {
        // SAFETY: every payload is preceded by its header.
        unsafe { *(payload.sub(HEADER) as *const usize) }
    }

    pub unsafe fn alloc(size: usize) -> *mut u8 {
        let Some(size) = size.max(1).checked_add(ALIGN - 1).map(|s| s & !(ALIGN - 1)) else {
            return ptr::null_mut();
        };
        // SAFETY: single-threaded access to the heap statics.
        unsafe {
            // First fit from the free list.
            let mut link = ptr::addr_of_mut!(FREE);
            while !(*link).is_null() {
                let block = *link;
                if size_of_block(block) >= size {
                    *link = *(block as *mut *mut u8);
                    return block;
                }
                link = block as *mut *mut u8;
            }
            // Otherwise from the arena.
            let next = NEXT;
            let Some(end) = next.checked_add(HEADER + size) else { return ptr::null_mut() };
            if end > ARENA_SIZE {
                return ptr::null_mut();
            }
            NEXT = end;
            let header = (ptr::addr_of_mut!(ARENA) as *mut u8).add(next);
            *(header as *mut usize) = size;
            header.add(HEADER)
        }
    }

    pub unsafe fn free(block: *mut u8) {
        if block.is_null() {
            return;
        }
        // SAFETY: block came from alloc; single-threaded access.
        unsafe {
            *(block as *mut *mut u8) = FREE;
            FREE = block;
        }
    }
}

/// # Safety
/// Plain C allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malloc(size: usize) -> *mut c_void {
    // SAFETY: heap access.
    unsafe { heap::alloc(size).cast() }
}

/// # Safety
/// Plain C allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn calloc(count: usize, size: usize) -> *mut c_void {
    let Some(total) = count.checked_mul(size) else { return ptr::null_mut() };
    // SAFETY: heap access; the new block has room for `total` bytes. Reused blocks
    // are not zero, so clear it.
    unsafe {
        let p = heap::alloc(total);
        if !p.is_null() {
            ptr::write_bytes(p, 0, total);
        }
        p.cast()
    }
}

/// # Safety
/// `block` must be null or come from malloc or calloc, and not be freed already.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free(block: *mut c_void) {
    // SAFETY: caller contract.
    unsafe { heap::free(block.cast()) }
}

// String functions read through read_volatile so LLVM cannot recognize the loops
// and compile them into calls to the very functions being defined.

/// # Safety
/// `s` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const u8) -> usize {
    let mut n = 0;
    // SAFETY: caller contract.
    while unsafe { ptr::read_volatile(s.add(n)) } != 0 {
        n += 1;
    }
    n
}

/// Compare at most `n` bytes as unsigned chars, stopping after a NUL.
///
/// # Safety
/// `a` and `b` must be readable up to `n` bytes or their NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: caller contract.
        let (x, y) = unsafe { (ptr::read_volatile(a.add(i)), ptr::read_volatile(b.add(i))) };
        if x != y {
            return i32::from(x) - i32::from(y);
        }
        if x == 0 {
            break;
        }
    }
    0
}

// ---- stdio ----

#[unsafe(no_mangle)]
pub extern "C" fn __iob_func() -> *mut FILE {
    not_implemented("msvcrt.__iob_func");
    ptr::null_mut()
}

/// Variadic in C. The extra arguments are not read, so a fixed signature is
/// call-compatible under the Windows x64 convention.
#[unsafe(no_mangle)]
pub extern "C" fn fprintf(_stream: *mut FILE, _format: *const u8) -> i32 {
    not_implemented("msvcrt.fprintf");
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn vfprintf(_stream: *mut FILE, _format: *const u8, _args: *mut c_void) -> i32 {
    not_implemented("msvcrt.vfprintf");
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn fwrite(_buffer: *const c_void, _size: usize, _count: usize, _stream: *mut FILE) -> usize {
    not_implemented("msvcrt.fwrite");
    0
}
