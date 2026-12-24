// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Reading environment variables.
//!
//! Original, from the Win32 documentation and tests/programs/environment.c on Windows.
//! The block is the one the host built (ADR-013) and nothing changes it yet. Names
//! compare without regard to the case of ASCII letters.

use core::ffi::c_void;
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::ERROR_ENVVAR_NOT_FOUND;
use windows_sys::Win32::System::Threading::RTL_USER_PROCESS_PARAMETERS;

use crate::heap::{GetProcessHeap, HeapAlloc, HeapFree};
use crate::paths::units;
use crate::{abi, set_last_error, teb};

/// The whole block, its last NUL included.
fn block() -> &'static [u16] {
    // SAFETY: Bathyal builds the PEB, the process parameters and the block before
    // guest code runs, and the block ends in an empty string.
    unsafe {
        let parameters = (*(*teb()).ProcessEnvironmentBlock).ProcessParameters.cast::<abi::ProcessParameters<RTL_USER_PROCESS_PARAMETERS>>();
        let start = (*parameters).environment;
        let mut end = 0;
        while *start.add(end) != 0 || *start.add(end + 1) != 0 {
            end += 1;
        }
        core::slice::from_raw_parts(start, end + 2)
    }
}

fn upper(unit: u16) -> u16 {
    if unit < 0x80 { u16::from((unit as u8).to_ascii_uppercase()) } else { unit }
}

/// The value of the variable `name`, without its NUL.
pub fn variable(name: &[u16]) -> Option<&'static [u16]> {
    if name.is_empty() {
        return None;
    }
    block().split(|&u| u == 0).find_map(|entry| {
        let found = entry.len() > name.len() && entry[name.len()] == u16::from(b'=') && entry.iter().zip(name).all(|(&a, &b)| upper(a) == upper(b));
        found.then(|| &entry[name.len() + 1..])
    })
}

/// The value's length, or the size needed, NUL included, when the buffer is too small.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string and `buffer` writable for `size` units.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetEnvironmentVariableW(name: *const u16, buffer: *mut u16, size: u32) -> u32 {
    // SAFETY: caller contract.
    let Some(name) = (unsafe { units(name) }) else { return 0 };
    let Some(value) = variable(name) else {
        set_last_error(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    };
    // SAFETY: caller contract; room checked first.
    unsafe {
        if value.len() >= size as usize {
            // Observed on Windows: a buffer that is too small becomes an empty string.
            if size != 0 {
                *buffer = 0;
            }
            return value.len() as u32 + 1;
        }
        ptr::copy_nonoverlapping(value.as_ptr(), buffer, value.len());
        *buffer.add(value.len()) = 0;
    }
    value.len() as u32
}

/// A copy of the block, which the caller frees with FreeEnvironmentStringsW.
#[unsafe(no_mangle)]
pub extern "system" fn GetEnvironmentStringsW() -> *mut u16 {
    let block = block();
    let copy = HeapAlloc(GetProcessHeap(), 0, size_of_val(block)).cast::<u16>();
    if !copy.is_null() {
        // SAFETY: a new block of the same size.
        unsafe { ptr::copy_nonoverlapping(block.as_ptr(), copy, block.len()) };
    }
    copy
}

/// # Safety
/// `block` must come from GetEnvironmentStringsW.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FreeEnvironmentStringsW(block: *const u16) -> BOOL {
    // SAFETY: caller contract.
    unsafe { HeapFree(GetProcessHeap(), 0, block.cast::<c_void>().cast_mut()) }
}
