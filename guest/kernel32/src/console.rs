// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Console modes, typed input and the screen's size. The console itself is Bathyal's
//! (`IOCTL_BATHYAL_CONSOLE_*`): the terminal the standard streams are on.
//!
//! Original, from the Win32 documentation and tests/programs/console.c on Windows.

use core::ffi::c_void;
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{FALSE, HANDLE, NTSTATUS, TRUE};
use windows_sys::Win32::System::Console::{
    CONSOLE_READCONSOLE_CONTROL, CONSOLE_SCREEN_BUFFER_INFO, COORD, FOREGROUND_BLUE, FOREGROUND_GREEN, FOREGROUND_RED, SMALL_RECT,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::{abi, fail, not_implemented, NtDeviceIoControlFile};

/// One request to the console. Returns the bytes transferred.
fn control(console: HANDLE, code: u32, input: &[u8], output: *mut c_void, size: u32) -> Result<usize, NTSTATUS> {
    let mut iosb = IO_STATUS_BLOCK { Anonymous: unsafe { core::mem::zeroed() }, Information: 0 };
    // SAFETY: input is readable for its length; Bathyal checks the output and handle.
    let status = unsafe {
        NtDeviceIoControlFile(console, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut iosb, code, input.as_ptr().cast(), input.len() as u32, output, size)
    };
    if status < 0 { Err(status) } else { Ok(iosb.Information) }
}

/// # Safety
/// `mode` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetConsoleMode(console: HANDLE, mode: *mut u32) -> BOOL {
    match control(console, abi::IOCTL_BATHYAL_CONSOLE_GET_MODE, &[], mode.cast(), 4) {
        Ok(_) => TRUE,
        Err(status) => fail(status),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleMode(console: HANDLE, mode: u32) -> BOOL {
    match control(console, abi::IOCTL_BATHYAL_CONSOLE_SET_MODE, &mode.to_le_bytes(), ptr::null_mut(), 0) {
        Ok(_) => TRUE,
        Err(status) => fail(status),
    }
}

/// Blocks until a line is typed. Text that does not fit stays for the next read.
///
/// # Safety
/// `buffer` must be writable for `chars` units and `read` writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ReadConsoleW(console: HANDLE, buffer: *mut c_void, chars: u32, read: *mut u32, control_keys: *const CONSOLE_READCONSOLE_CONTROL) -> BOOL {
    if !control_keys.is_null() {
        not_implemented("kernel32.ReadConsoleW with control keys");
        return FALSE;
    }
    match control(console, abi::IOCTL_BATHYAL_CONSOLE_READ, &[], buffer, chars.saturating_mul(2)) {
        Ok(bytes) => {
            // SAFETY: caller contract.
            unsafe { *read = (bytes / 2) as u32 };
            TRUE
        }
        Err(status) => fail(status),
    }
}

/// The screen has the terminal's size, white on black. A terminal does not say where
/// its cursor is, so that is always the top left.
///
/// # Safety
/// `info` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetConsoleScreenBufferInfo(console: HANDLE, info: *mut CONSOLE_SCREEN_BUFFER_INFO) -> BOOL {
    let mut size = [0u16; 2];
    if let Err(status) = control(console, abi::IOCTL_BATHYAL_CONSOLE_SIZE, &[], size.as_mut_ptr().cast(), 4) {
        return fail(status);
    }
    let size = COORD { X: size[0] as i16, Y: size[1] as i16 };
    // SAFETY: caller contract.
    unsafe {
        *info = CONSOLE_SCREEN_BUFFER_INFO {
            dwSize: size,
            dwCursorPosition: COORD { X: 0, Y: 0 },
            wAttributes: FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE,
            srWindow: SMALL_RECT { Left: 0, Top: 0, Right: size.X - 1, Bottom: size.Y - 1 },
            dwMaximumWindowSize: size,
        };
    }
    TRUE
}

/// The code page a console starts with, the OEM one.
#[unsafe(no_mangle)]
pub extern "system" fn GetConsoleOutputCP() -> u32 {
    crate::locale::OEM
}
