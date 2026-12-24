// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Code page facts, character classes and case mapping.
//!
//! Original, from the Win32 documentation. The ANSI code page is 1252 and the OEM
//! code page 437, a US English Windows. Classes and case cover the characters of code
//! page 1252, with Windows' own answers (observed, see PROVENANCE.md); any other
//! character is logged and fails.

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, FALSE, TRUE};
use windows_sys::Win32::Globalization::{
    C1_ALPHA, C1_BLANK, C1_CNTRL, C1_DEFINED, C1_DIGIT, C1_LOWER, C1_PUNCT, C1_SPACE, C1_UPPER, C1_XDIGIT, CPINFO, CP_ACP, CP_OEMCP, CP_THREAD_ACP,
    CP_UTF8, CT_CTYPE1, LCMAP_LOWERCASE, LCMAP_UPPERCASE,
};

use crate::text::ansi_byte;
use crate::{not_implemented, set_last_error};

pub const ANSI: u32 = 1252;
pub const OEM: u32 = 437;

#[unsafe(no_mangle)]
pub extern "system" fn GetACP() -> u32 {
    ANSI
}

#[unsafe(no_mangle)]
pub extern "system" fn GetOEMCP() -> u32 {
    OEM
}

/// The code pages Bathyal knows. Unlike GetCPInfo, not the CP_ACP names.
#[unsafe(no_mangle)]
pub extern "system" fn IsValidCodePage(code_page: u32) -> BOOL {
    BOOL::from(matches!(code_page, ANSI | OEM | CP_UTF8))
}

/// # Safety
/// `info` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetCPInfo(code_page: u32, info: *mut CPINFO) -> BOOL {
    let max = match code_page {
        ANSI | OEM | CP_ACP | CP_OEMCP | CP_THREAD_ACP => 1,
        CP_UTF8 => 4,
        _ => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    };
    // SAFETY: caller contract.
    unsafe { *info = CPINFO { MaxCharSize: max, DefaultChar: [b'?', 0], LeadByte: [0; 12] } };
    TRUE
}

/// CT_CTYPE1 classes of code page 1252's bytes from 0x80, as Windows reports them.
/// They follow no rule worth writing down: U+00AA is punctuation as well as a
/// lowercase letter.
const UPPER_HALF: [u16; 128] = [
    0x0200, 0x0220, 0x0210, 0x0302, 0x0210, 0x0210, 0x0210, 0x0210, 0x0200, 0x0210, 0x0301, 0x0210, 0x0301, 0x0220, 0x0301, 0x0220, //
    0x0220, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, 0x0200, 0x0200, 0x0302, 0x0210, 0x0302, 0x0220, 0x0302, 0x0301, //
    0x0248, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, 0x0312, 0x0210, 0x0210, 0x0230, 0x0210, 0x0210, //
    0x0210, 0x0210, 0x0214, 0x0214, 0x0210, 0x0312, 0x0210, 0x0210, 0x0210, 0x0214, 0x0312, 0x0210, 0x0210, 0x0210, 0x0210, 0x0210, //
    0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, //
    0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0210, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0301, 0x0302, //
    0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, //
    0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0210, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302, 0x0302,
];

/// The CT_CTYPE1 class of an ASCII character.
fn ascii_class(c: u8) -> u32 {
    let kind = match c {
        b'\t' => C1_SPACE | C1_BLANK | C1_CNTRL,
        0x0A..=0x0D => C1_SPACE | C1_CNTRL,
        b' ' => C1_SPACE | C1_BLANK,
        0x00..=0x1F | 0x7F => C1_CNTRL,
        b'0'..=b'9' => C1_DIGIT | C1_XDIGIT,
        b'A'..=b'F' => C1_UPPER | C1_ALPHA | C1_XDIGIT,
        b'a'..=b'f' => C1_LOWER | C1_ALPHA | C1_XDIGIT,
        b'G'..=b'Z' => C1_UPPER | C1_ALPHA,
        b'g'..=b'z' => C1_LOWER | C1_ALPHA,
        _ => C1_PUNCT,
    };
    kind | C1_DEFINED
}

fn class(unit: u16) -> Option<u16> {
    match ansi_byte(u32::from(unit))? {
        c @ 0..=0x7F => Some(ascii_class(c) as u16),
        c => Some(UPPER_HALF[usize::from(c) - 0x80]),
    }
}

fn lower(unit: u16) -> u16 {
    match unit {
        0x41..=0x5A | 0xC0..=0xD6 | 0xD8..=0xDE => unit + 0x20,
        0x0152 | 0x0160 | 0x017D => unit + 1,
        0x0178 => 0xFF,
        _ => unit,
    }
}

/// U+00B5 (micro) and U+00DF (sharp s) stay as they are.
fn upper(unit: u16) -> u16 {
    match unit {
        0x61..=0x7A | 0xE0..=0xF6 | 0xF8..=0xFE => unit - 0x20,
        0x0153 | 0x0161 | 0x017E => unit - 1,
        0x0192 => 0x0191,
        0xFF => 0x0178,
        _ => unit,
    }
}

/// The `length` units at `text`, or up to and with the NUL if it is negative.
///
/// # Safety
/// `text` must hold them.
unsafe fn input<'a>(text: *const u16, length: i32) -> &'a [u16] {
    // SAFETY: caller contract.
    unsafe {
        let len = if length < 0 { (0..).find(|&i| *text.add(i) == 0).unwrap_or(0) + 1 } else { length as usize };
        core::slice::from_raw_parts(text, len)
    }
}

/// # Safety
/// `text` must hold `length` units (or be NUL-terminated if negative) and `classes`
/// be writable for as many.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetStringTypeW(kind: u32, text: *const u16, length: i32, classes: *mut u16) -> BOOL {
    if text.is_null() || length == 0 || classes.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if kind != CT_CTYPE1 {
        not_implemented("kernel32.GetStringTypeW: CT_CTYPE2 and CT_CTYPE3");
        return FALSE;
    }
    // SAFETY: caller contract.
    for (i, &unit) in unsafe { input(text, length) }.iter().enumerate() {
        let Some(class) = class(unit) else {
            not_implemented("kernel32.GetStringTypeW beyond code page 1252");
            return FALSE;
        };
        // SAFETY: caller contract.
        unsafe { *classes.add(i) = class };
    }
    TRUE
}

/// Lowercase or uppercase, one unit for one unit. The locale makes no difference to
/// the characters covered.
///
/// # Safety
/// `text` must hold `length` units (or be NUL-terminated if negative) and `out` be
/// writable for `capacity` when it is not 0.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LCMapStringW(_locale: u32, flags: u32, text: *const u16, length: i32, out: *mut u16, capacity: i32) -> i32 {
    if text.is_null() || length == 0 || capacity < 0 || (out.is_null() && capacity != 0) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let map = match flags {
        LCMAP_LOWERCASE => lower,
        LCMAP_UPPERCASE => upper,
        _ => {
            not_implemented("kernel32.LCMapStringW flags");
            return 0;
        }
    };
    // SAFETY: caller contract.
    let text = unsafe { input(text, length) };
    if text.iter().any(|&unit| ansi_byte(u32::from(unit)).is_none()) {
        not_implemented("kernel32.LCMapStringW beyond code page 1252");
        return 0;
    }
    if capacity != 0 {
        if text.len() > capacity as usize {
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        for (i, &unit) in text.iter().enumerate() {
            // SAFETY: caller contract; room checked above. In-place mapping is allowed.
            unsafe { *out.add(i) = map(unit) };
        }
    }
    text.len() as i32
}
