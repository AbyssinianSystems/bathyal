// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Code page conversion: MultiByteToWideChar and WideCharToMultiByte.
//!
//! Original, from the Win32 documentation. UTF-8 (CP_UTF8) is complete. The ANSI and
//! OEM code pages are ASCII only until a program needs more: other bytes and
//! characters are logged and fail with ERROR_NO_UNICODE_TRANSLATION. Invalid UTF-8
//! becomes U+FFFD and unpaired surrogates become U+FFFD, unless the caller asks for
//! an error instead.

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FLAGS, ERROR_INVALID_PARAMETER, ERROR_NO_UNICODE_TRANSLATION, FALSE, TRUE};
use windows_sys::Win32::Globalization::{CP_ACP, CP_OEMCP, CP_THREAD_ACP, CP_UTF8, MB_ERR_INVALID_CHARS, WC_ERR_INVALID_CHARS};

use crate::{not_implemented, set_last_error};

const REPLACEMENT: u32 = 0xFFFD;

enum Page {
    Utf8,
    Ascii,
}

fn page(code_page: u32) -> Option<Page> {
    match code_page {
        CP_UTF8 => Some(Page::Utf8),
        CP_ACP | CP_OEMCP | CP_THREAD_ACP => Some(Page::Ascii),
        _ => None,
    }
}

/// Decode one UTF-8 sequence at the start of `bytes`: the code point (None if
/// invalid) and how many bytes it used.
fn decode_utf8(bytes: &[u8]) -> (Option<u32>, usize) {
    let b0 = u32::from(bytes[0]);
    let (len, min, first) = match bytes[0] {
        0x00..=0x7F => return (Some(b0), 1),
        0xC2..=0xDF => (2, 0x80, b0 & 0x1F),
        0xE0..=0xEF => (3, 0x800, b0 & 0x0F),
        0xF0..=0xF4 => (4, 0x10000, b0 & 0x07),
        _ => return (None, 1),
    };
    let mut c = first;
    for i in 1..len {
        match bytes.get(i) {
            Some(&b) if b & 0xC0 == 0x80 => c = (c << 6) | u32::from(b & 0x3F),
            _ => return (None, i),
        }
    }
    if c < min || c > 0x10FFFF || (0xD800..0xE000).contains(&c) {
        return (None, len);
    }
    (Some(c), len)
}

/// Count, or write, the output; Err(error) on failure.
fn convert_to_wide(page: Page, strict: bool, input: &[u8], mut out: Option<&mut [u16]>) -> Result<usize, u32> {
    let mut n = 0;
    let mut put = |unit: u16, out: &mut Option<&mut [u16]>| -> Result<(), u32> {
        if let Some(buf) = out.as_deref_mut() {
            *buf.get_mut(n).ok_or(ERROR_INSUFFICIENT_BUFFER)? = unit;
        }
        n += 1;
        Ok(())
    };
    let mut i = 0;
    while i < input.len() {
        let (c, used) = match page {
            Page::Utf8 => decode_utf8(&input[i..]),
            Page::Ascii if input[i] < 0x80 => (Some(u32::from(input[i])), 1),
            Page::Ascii => {
                not_implemented("kernel32.MultiByteToWideChar: ANSI code page beyond ASCII");
                return Err(ERROR_NO_UNICODE_TRANSLATION);
            }
        };
        i += used;
        let c = match c {
            Some(c) => c,
            None if strict => return Err(ERROR_NO_UNICODE_TRANSLATION),
            None => REPLACEMENT,
        };
        if c >= 0x10000 {
            put((0xD800 + ((c - 0x10000) >> 10)) as u16, &mut out)?;
            put((0xDC00 + ((c - 0x10000) & 0x3FF)) as u16, &mut out)?;
        } else {
            put(c as u16, &mut out)?;
        }
    }
    Ok(n)
}

fn convert_to_multibyte(page: Page, strict: bool, input: &[u16], mut out: Option<&mut [u8]>) -> Result<usize, u32> {
    let mut n = 0;
    let mut i = 0;
    while i < input.len() {
        let unit = u32::from(input[i]);
        i += 1;
        let c = match unit {
            0xD800..=0xDBFF if i < input.len() && (0xDC00..0xE000).contains(&u32::from(input[i])) => {
                let low = u32::from(input[i]);
                i += 1;
                Some(0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00))
            }
            0xD800..=0xDFFF => None,
            _ => Some(unit),
        };
        let c = match c {
            Some(c) => c,
            None if strict => return Err(ERROR_NO_UNICODE_TRANSLATION),
            None => REPLACEMENT,
        };
        let mut bytes = [0u8; 4];
        let encoded: &[u8] = match page {
            Page::Utf8 => char::from_u32(c).unwrap_or('\u{FFFD}').encode_utf8(&mut bytes).as_bytes(),
            Page::Ascii if c < 0x80 => {
                bytes[0] = c as u8;
                &bytes[..1]
            }
            Page::Ascii => {
                not_implemented("kernel32.WideCharToMultiByte: ANSI code page beyond ASCII");
                return Err(ERROR_NO_UNICODE_TRANSLATION);
            }
        };
        if let Some(buf) = out.as_deref_mut() {
            let dest = buf.get_mut(n..n + encoded.len()).ok_or(ERROR_INSUFFICIENT_BUFFER)?;
            dest.copy_from_slice(encoded);
        }
        n += encoded.len();
    }
    Ok(n)
}

/// # Safety
/// `input` must hold `length` bytes (or be NUL-terminated if `length` is -1);
/// `output` must be writable for `capacity` units when `capacity` is not 0.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn MultiByteToWideChar(code_page: u32, flags: u32, input: *const u8, length: i32, output: *mut u16, capacity: i32) -> i32 {
    let Some(page) = page(code_page) else {
        not_implemented("kernel32.MultiByteToWideChar: code page");
        return 0;
    };
    if flags & !MB_ERR_INVALID_CHARS != 0 {
        set_last_error(ERROR_INVALID_FLAGS);
        return 0;
    }
    if input.is_null() || length == 0 || length < -1 || capacity < 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: caller contract; with -1 the NUL is converted too.
    let input = unsafe {
        let len = if length == -1 { (0..).find(|&i| *input.add(i) == 0).unwrap() + 1 } else { length as usize };
        core::slice::from_raw_parts(input, len)
    };
    // SAFETY: caller contract.
    let out = (capacity != 0).then(|| unsafe { core::slice::from_raw_parts_mut(output, capacity as usize) });
    match convert_to_wide(page, flags & MB_ERR_INVALID_CHARS != 0, input, out) {
        Ok(n) => n as i32,
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

/// # Safety
/// `input` must hold `length` units (or be NUL-terminated if `length` is -1);
/// `output` must be writable for `capacity` bytes when `capacity` is not 0.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WideCharToMultiByte(
    code_page: u32,
    flags: u32,
    input: *const u16,
    length: i32,
    output: *mut u8,
    capacity: i32,
    default_char: *const u8,
    used_default: *mut BOOL,
) -> i32 {
    let Some(page) = page(code_page) else {
        not_implemented("kernel32.WideCharToMultiByte: code page");
        return 0;
    };
    if flags & !WC_ERR_INVALID_CHARS != 0 {
        not_implemented("kernel32.WideCharToMultiByte flags");
        return 0;
    }
    // Documented: for UTF-8 the default character arguments must be null.
    if input.is_null() || length == 0 || length < -1 || capacity < 0 || (matches!(page, Page::Utf8) && (!default_char.is_null() || !used_default.is_null())) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if !used_default.is_null() {
        // SAFETY: caller-provided out pointer. ASCII never needs the default.
        unsafe { *used_default = FALSE };
    }
    // SAFETY: caller contract.
    let input = unsafe {
        let len = if length == -1 { (0..).find(|&i| *input.add(i) == 0).unwrap() + 1 } else { length as usize };
        core::slice::from_raw_parts(input, len)
    };
    // SAFETY: caller contract.
    let out = (capacity != 0).then(|| unsafe { core::slice::from_raw_parts_mut(output, capacity as usize) });
    match convert_to_multibyte(page, flags & WC_ERR_INVALID_CHARS != 0, input, out) {
        Ok(n) => n as i32,
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

/// Bathyal's code pages have no lead bytes.
#[unsafe(no_mangle)]
pub extern "system" fn IsDBCSLeadByteEx(_code_page: u32, _byte: u8) -> BOOL {
    FALSE
}

/// File names in ANSI calls use the ANSI code page, the default.
#[unsafe(no_mangle)]
pub extern "system" fn AreFileApisANSI() -> BOOL {
    TRUE
}
