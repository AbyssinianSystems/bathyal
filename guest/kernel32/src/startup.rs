// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! What a C runtime asks about the process as it starts: startup information, the
//! command line, the environment and the executable's path.
//!
//! Original, from the Win32 documentation. Bathyal passes no environment to the
//! program yet, so its environment block is empty, which Windows allows too.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_MOD_NOT_FOUND, ERROR_SUCCESS, HMODULE, UNICODE_STRING};
use windows_sys::Win32::System::Threading::{RTL_USER_PROCESS_PARAMETERS, STARTUPINFOW};

use crate::heap::{GetProcessHeap, HeapAlloc, HeapFree};
use crate::paths::full_path;
use crate::system::image_base;
use crate::text::ansi_byte;
use crate::{not_implemented, set_last_error, teb};

fn parameters() -> &'static RTL_USER_PROCESS_PARAMETERS {
    // SAFETY: Bathyal builds the PEB and process parameters before guest code runs,
    // and nothing changes them.
    unsafe { &*(*(*teb()).ProcessEnvironmentBlock).ProcessParameters }
}

fn text(s: &'static UNICODE_STRING) -> &'static [u16] {
    if s.Buffer.is_null() {
        return &[];
    }
    // SAFETY: Bathyal built the string.
    unsafe { core::slice::from_raw_parts(s.Buffer, usize::from(s.Length) / 2) }
}

/// Only the size: Bathyal's processes have no title, desktop or window settings, and
/// inherit no C runtime file table (`lpReserved2`).
///
/// # Safety
/// `info` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetStartupInfoW(info: *mut STARTUPINFOW) {
    // SAFETY: all-zero is a valid STARTUPINFOW; caller contract.
    unsafe { *info = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..core::mem::zeroed() } };
}

/// The process's own copy, NUL-terminated by the host.
#[unsafe(no_mangle)]
pub extern "system" fn GetCommandLineW() -> *const u16 {
    parameters().CommandLine.Buffer
}

static COMMAND_LINE_A: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());

/// The command line in the ANSI code page, converted once and kept. A character the
/// code page lacks becomes '?'; Windows picks a similar one where it can.
#[unsafe(no_mangle)]
pub extern "system" fn GetCommandLineA() -> *const u8 {
    let kept = COMMAND_LINE_A.load(Ordering::Acquire);
    if !kept.is_null() {
        return kept;
    }
    let wide = text(&parameters().CommandLine);
    let block = HeapAlloc(GetProcessHeap(), 0, wide.len() + 1).cast::<u8>();
    if block.is_null() {
        return block;
    }
    // SAFETY: a new block of len + 1 bytes; one unit gives at most one byte.
    let bytes = unsafe { core::slice::from_raw_parts_mut(block, wide.len() + 1) };
    let mut n = 0;
    for c in char::decode_utf16(wide.iter().copied()) {
        let c = c.map_or(0xFFFD, u32::from);
        bytes[n] = ansi_byte(c).unwrap_or(b'?');
        n += 1;
    }
    bytes[n] = 0;
    match COMMAND_LINE_A.compare_exchange(ptr::null_mut(), block, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => block,
        Err(first) => {
            // SAFETY: this thread's block, which nobody else has seen.
            unsafe { HeapFree(GetProcessHeap(), 0, block.cast()) };
            first
        }
    }
}

/// A new block the caller frees with FreeEnvironmentStringsW. Empty: two NULs.
#[unsafe(no_mangle)]
pub extern "system" fn GetEnvironmentStringsW() -> *mut u16 {
    let block = HeapAlloc(GetProcessHeap(), 0, 4).cast::<u16>();
    if !block.is_null() {
        // SAFETY: a new block of two units.
        unsafe { ptr::write_bytes(block, 0, 2) };
    }
    block
}

/// # Safety
/// `block` must come from GetEnvironmentStringsW.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FreeEnvironmentStringsW(block: *const u16) -> BOOL {
    // SAFETY: caller contract.
    unsafe { HeapFree(GetProcessHeap(), 0, block.cast::<c_void>().cast_mut()) }
}

/// The executable's path. Bathyal knows only its file name, so the path is in the
/// initial current directory, wherever the host file is.
///
/// # Safety
/// `buffer` must be writable for `size` units.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetModuleFileNameW(module: HMODULE, buffer: *mut u16, size: u32) -> u32 {
    if !module.is_null() && module != image_base() {
        not_implemented("kernel32.GetModuleFileNameW of a DLL");
        set_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    let Some(path) = full_path(text(&parameters().ImagePathName)) else { return 0 };
    let path = path.as_slice();
    if size == 0 {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // Documented: a buffer that is too small gets a cut, NUL-terminated path, and the
    // result is the buffer size.
    let kept = path.len().min(size as usize - 1);
    // SAFETY: caller contract; kept + 1 is at most size.
    unsafe {
        ptr::copy_nonoverlapping(path.as_ptr(), buffer, kept);
        *buffer.add(kept) = 0;
    }
    if kept < path.len() {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return size;
    }
    set_last_error(ERROR_SUCCESS);
    kept as u32
}
