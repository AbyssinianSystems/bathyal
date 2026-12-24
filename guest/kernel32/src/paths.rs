// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Path names: GetFullPathNameW, and full paths turned into the NT names ntdll takes.
//!
//! Original. Normalization follows Microsoft's documentation of Windows path formats
//! ("File path formats on Windows systems"): separators are `\` or `/` and runs of
//! them collapse, `.` segments go, `..` removes the segment before it but never the
//! root, and unless the path ends in a separator, trailing periods and spaces leave
//! its last segment. `\\?\` paths are taken as they are. The current directory is
//! `RTL_USER_PROCESS_PARAMETERS.CurrentDirectory.DosPath`, always a full path ending
//! in `\`. UNC and device paths are not implemented.

use core::ffi::c_void;
use core::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_NAME, ERROR_NOT_ENOUGH_MEMORY, HANDLE, UNICODE_STRING};
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, DRIVE_NO_ROOT_DIR};

use crate::heap::GetProcessHeap;
use crate::{abi, not_implemented, set_last_error, teb};

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn RtlAllocateHeap(heap: HANDLE, flags: u32, size: usize) -> *mut c_void;
    fn RtlFreeHeap(heap: HANDLE, flags: u32, block: *mut c_void) -> u8;
}

/// Longest name a UNICODE_STRING holds, in UTF-16 units.
pub const MAX_NAME: usize = 32767;

const BACKSLASH: u16 = b'\\' as u16;
const SLASH: u16 = b'/' as u16;

fn is_separator(c: u16) -> bool {
    c == BACKSLASH || c == SLASH
}

/// A UTF-16 string on the process heap, with a fixed capacity.
pub struct Wide {
    ptr: *mut u16,
    len: usize,
    cap: usize,
}

impl Wide {
    fn with_capacity(cap: usize) -> Option<Self> {
        // SAFETY: plain heap call.
        let ptr = unsafe { RtlAllocateHeap(GetProcessHeap(), 0, 2 * cap.max(1)) }.cast::<u16>();
        if ptr.is_null() {
            set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return None;
        }
        Some(Self { ptr, len: 0, cap })
    }

    fn push(&mut self, units: &[u16]) {
        assert!(self.len + units.len() <= self.cap, "capacity reserved up front");
        // SAFETY: within capacity, checked above.
        unsafe { ptr::copy_nonoverlapping(units.as_ptr(), self.ptr.add(self.len), units.len()) };
        self.len += units.len();
    }

    pub fn as_slice(&self) -> &[u16] {
        // SAFETY: the first `len` units are initialized.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// A UNICODE_STRING over the units; valid while `self` lives.
    pub fn unicode(&self) -> UNICODE_STRING {
        UNICODE_STRING { Length: (2 * self.len) as u16, MaximumLength: (2 * self.len) as u16, Buffer: self.ptr }
    }
}

impl Drop for Wide {
    fn drop(&mut self) {
        // SAFETY: allocated in with_capacity.
        unsafe { RtlFreeHeap(GetProcessHeap(), 0, self.ptr.cast()) };
    }
}

/// The current directory, a full path ending in `\`.
fn current_directory() -> &'static [u16] {
    // SAFETY: the process parameters live for the process; nt fills DosPath.
    unsafe {
        let params = (*(*teb()).ProcessEnvironmentBlock).ProcessParameters;
        let dos = &*(&raw const (*params).Reserved2[abi::PARAMS_CURRENT_DIRECTORY_SLOT]).cast::<UNICODE_STRING>();
        core::slice::from_raw_parts(dos.Buffer, usize::from(dos.Length) / 2)
    }
}

/// A NUL-terminated string's units, without the NUL, or None (error set) if too long.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
pub unsafe fn units<'a>(name: *const u16) -> Option<&'a [u16]> {
    let mut len = 0;
    // SAFETY: caller contract.
    while unsafe { *name.add(len) } != 0 {
        len += 1;
        if len > MAX_NAME {
            set_last_error(ERROR_FILENAME_EXCED_RANGE);
            return None;
        }
    }
    // SAFETY: the units before the NUL.
    Some(unsafe { core::slice::from_raw_parts(name, len) })
}

/// `name` as a full path, normalized. None with the last error set on failure.
pub fn full_path(name: &[u16]) -> Option<Wide> {
    if name.starts_with(&[BACKSLASH, BACKSLASH, u16::from(b'?'), BACKSLASH]) {
        let mut out = Wide::with_capacity(name.len())?;
        out.push(name);
        return Some(out);
    }
    if name.len() >= 2 && is_separator(name[0]) && is_separator(name[1]) {
        not_implemented("kernel32: UNC and device paths");
        return None;
    }
    if name.is_empty() {
        set_last_error(ERROR_INVALID_NAME);
        return None;
    }
    let cwd = current_directory();
    let drive_letter = |c: u16| c < 0x80 && (c as u8).is_ascii_alphabetic();
    // The base it is relative to (a full path ending in `\`) and the rest.
    let root_buf = [name[0], u16::from(b':'), BACKSLASH];
    let (base, rest): (&[u16], &[u16]) = if name.len() >= 2 && drive_letter(name[0]) && name[1] == u16::from(b':') {
        if name.len() >= 3 && is_separator(name[2]) {
            (&root_buf, &name[3..])
        } else if (name[0] as u8).eq_ignore_ascii_case(&(cwd[0] as u8)) {
            (cwd, &name[2..])
        } else {
            (&root_buf, &name[2..])
        }
    } else if is_separator(name[0]) {
        (&cwd[..3], &name[1..])
    } else {
        (cwd, name)
    };
    let mut out = Wide::with_capacity(base.len() + rest.len() + 1)?;
    out.push(&base[..3]);
    let root = 3;
    let trailing = rest.last().is_some_and(|&c| is_separator(c)) || (rest.is_empty() && base.len() > 3);
    for segment in base[3..].split(|&c| is_separator(c)).chain(rest.split(|&c| is_separator(c))) {
        match segment {
            [] => {}
            [d] if *d == u16::from(b'.') => {}
            [d, e] if *d == u16::from(b'.') && *e == u16::from(b'.') => {
                // Remove the last segment, never the root.
                let s = out.as_slice();
                let cut = s[root..].iter().rposition(|&c| c == BACKSLASH).map_or(root, |i| root + i);
                out.len = cut;
            }
            _ => {
                if out.len > root {
                    out.push(&[BACKSLASH]);
                }
                out.push(segment);
            }
        }
    }
    if trailing {
        if out.len > root {
            out.push(&[BACKSLASH]);
        }
    } else {
        // Trailing periods and spaces leave the last segment.
        let last = out.as_slice()[root..].iter().rposition(|&c| c == BACKSLASH).map_or(root, |i| root + i + 1);
        while out.len > last && matches!(out.as_slice()[out.len - 1], 0x2E | 0x20) {
            out.len -= 1;
        }
        if out.len == last && last > root {
            out.len -= 1;
        }
    }
    Some(out)
}

/// The NT name for a Win32 path: `\??\` and its full path.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
pub unsafe fn nt_name(name: *const u16) -> Option<Wide> {
    // SAFETY: caller contract.
    nt_name_of(unsafe { units(name) }?)
}

/// The NT name of the console's input or screen, if `name` is `CONIN$` or `CONOUT$` in
/// any case.
///
/// # Safety
/// `name` must be null or a NUL-terminated UTF-16 string.
pub unsafe fn console_name(name: *const u16) -> Option<Wide> {
    if name.is_null() {
        return None;
    }
    // SAFETY: caller contract.
    let name = unsafe { units(name) }?;
    ["\\??\\CONIN$", "\\??\\CONOUT$"].into_iter().find_map(|full| {
        let same = name.len() + 4 == full.len() && name.iter().zip(&full.as_bytes()[4..]).all(|(&a, &b)| a < 0x80 && (a as u8).eq_ignore_ascii_case(&b));
        if !same {
            return None;
        }
        let mut out = Wide::with_capacity(full.len())?;
        for b in full.bytes() {
            out.push(&[u16::from(b)]);
        }
        Some(out)
    })
}

pub fn nt_name_of(name: &[u16]) -> Option<Wide> {
    let full = full_path(name)?;
    let full = full.as_slice();
    let prefix = [BACKSLASH, u16::from(b'?'), u16::from(b'?'), BACKSLASH];
    // A \\?\ path already has its four-unit prefix; replace it.
    let body = if full.starts_with(&[BACKSLASH, BACKSLASH, u16::from(b'?'), BACKSLASH]) { &full[4..] } else { full };
    if body.len() + 4 > MAX_NAME {
        set_last_error(ERROR_FILENAME_EXCED_RANGE);
        return None;
    }
    let mut out = Wide::with_capacity(body.len() + 4)?;
    out.push(&prefix);
    out.push(body);
    Some(out)
}

/// # Safety
/// `name` must be a NUL-terminated UTF-16 string; `buffer` writable for `length`
/// units; `file_part` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFullPathNameW(name: *const u16, length: u32, buffer: *mut u16, file_part: *mut *mut u16) -> u32 {
    // SAFETY: caller contract.
    let Some(name) = (unsafe { units(name) }) else { return 0 };
    let Some(full) = full_path(name) else { return 0 };
    let full = full.as_slice();
    if full.len() + 1 > length as usize {
        return full.len() as u32 + 1;
    }
    // SAFETY: caller contract; room checked above.
    unsafe {
        ptr::copy_nonoverlapping(full.as_ptr(), buffer, full.len());
        *buffer.add(full.len()) = 0;
        if !file_part.is_null() {
            *file_part = match full.iter().rposition(|&c| c == BACKSLASH) {
                Some(i) if i + 1 < full.len() => buffer.add(i + 1),
                _ => ptr::null_mut(),
            };
        }
    }
    full.len() as u32
}

/// The first of TMP, TEMP and USERPROFILE that is set, as documented, with a trailing
/// backslash; else the root of the current drive.
///
/// # Safety
/// `buffer` must be writable for `length` units.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTempPathW(length: u32, buffer: *mut u16) -> u32 {
    let named = ["TMP", "TEMP", "USERPROFILE"].into_iter().find_map(|name| {
        let mut wide = [0u16; 11];
        for (unit, byte) in wide.iter_mut().zip(name.bytes()) {
            *unit = u16::from(byte);
        }
        crate::environment::variable(&wide[..name.len()]).filter(|value| !value.is_empty())
    });
    let Some(full) = full_path(named.unwrap_or(&current_directory()[..3])) else { return 0 };
    let path = full.as_slice();
    let backslash = path.last() != Some(&BACKSLASH);
    let total = path.len() + usize::from(backslash);
    if total + 1 > length as usize {
        return total as u32 + 1;
    }
    // SAFETY: caller contract; room checked above.
    unsafe {
        ptr::copy_nonoverlapping(path.as_ptr(), buffer, path.len());
        if backslash {
            *buffer.add(path.len()) = BACKSLASH;
        }
        *buffer.add(total) = 0;
    }
    total as u32
}

/// Without the trailing backslash, unless it is a drive's root. When the buffer is
/// too small, returns the size it needs, NUL included, and leaves it alone.
///
/// # Safety
/// `buffer` must be writable for `length` units.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetCurrentDirectoryW(length: u32, buffer: *mut u16) -> u32 {
    let mut directory = current_directory();
    if directory.len() > 3 {
        directory = &directory[..directory.len() - 1];
    }
    if directory.len() + 1 > length as usize {
        return directory.len() as u32 + 1;
    }
    // SAFETY: caller contract; room checked above.
    unsafe {
        ptr::copy_nonoverlapping(directory.as_ptr(), buffer, directory.len());
        *buffer.add(directory.len()) = 0;
    }
    directory.len() as u32
}

#[unsafe(no_mangle)]
pub extern "system" fn SetCurrentDirectoryW(_name: *const u16) -> windows_sys::core::BOOL {
    not_implemented("kernel32.SetCurrentDirectoryW");
    windows_sys::Win32::Foundation::FALSE
}

/// Drive C: is fixed; no other drive exists.
///
/// # Safety
/// `root` must be null or a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetDriveTypeW(root: *const u16) -> u32 {
    let cwd = current_directory();
    // SAFETY: caller contract.
    let name = if root.is_null() { &cwd[..3] } else { unsafe { units(root) }.unwrap_or(&[]) };
    let is_c = matches!(name, [d, c] | [d, c, _] if *c == u16::from(b':') && (*d as u8).eq_ignore_ascii_case(&(cwd[0] as u8)))
        && name.get(2).is_none_or(|&c| is_separator(c));
    if is_c { DRIVE_FIXED } else { DRIVE_NO_ROOT_DIR }
}
