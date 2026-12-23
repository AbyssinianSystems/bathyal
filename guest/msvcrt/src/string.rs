// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Memory, strings, character classes and number conversion, in the "C" locale.
//!
//! Original, from the C standard and Microsoft's C runtime documentation. Character
//! classes are ASCII; the class functions return msvcrt's documented class bits.
//! Byte loops read through read_volatile so LLVM cannot turn them into calls to the
//! very functions being defined.

use core::ffi::{c_char, c_void};
use core::ptr::{self, read_volatile};

use crate::heap;
use crate::misc::{set_errno, EINVAL, ERANGE};

// ---- memory ----

/// # Safety
/// Plain C allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn malloc(size: usize) -> *mut c_void {
    heap::alloc(size, false)
}

/// # Safety
/// Plain C allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn calloc(count: usize, size: usize) -> *mut c_void {
    match count.checked_mul(size) {
        Some(total) => heap::alloc(total, true),
        None => ptr::null_mut(),
    }
}

/// # Safety
/// `block` must be null or a live block from this C runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free(block: *mut c_void) {
    // SAFETY: caller contract.
    unsafe { heap::free(block) }
}

/// # Safety
/// `block` must be null or a live block from this C runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn realloc(block: *mut c_void, size: usize) -> *mut c_void {
    if block.is_null() {
        return heap::alloc(size, false);
    }
    if size == 0 {
        // SAFETY: caller contract.
        unsafe { heap::free(block) };
        return ptr::null_mut();
    }
    // SAFETY: caller contract.
    unsafe { heap::realloc(block, size) }
}

/// # Safety
/// `s` must be readable for `n` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memchr(s: *const c_void, c: i32, n: usize) -> *mut c_void {
    let s = s.cast::<u8>();
    for i in 0..n {
        // SAFETY: caller contract.
        if unsafe { read_volatile(s.add(i)) } == c as u8 {
            // SAFETY: inside the range.
            return unsafe { s.add(i) }.cast_mut().cast();
        }
    }
    ptr::null_mut()
}

// ---- strings ----

/// # Safety
/// `s` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    let mut n = 0;
    // SAFETY: caller contract.
    while unsafe { read_volatile(s.add(n)) } != 0 {
        n += 1;
    }
    n
}

/// # Safety
/// `s` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wcslen(s: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: caller contract.
    while unsafe { read_volatile(s.add(n)) } != 0 {
        n += 1;
    }
    n
}

/// # Safety
/// `a` and `b` must be readable up to `n` bytes or their NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: caller contract.
        let (x, y) = unsafe { (read_volatile(a.add(i)), read_volatile(b.add(i))) };
        if x != y {
            return i32::from(x) - i32::from(y);
        }
        if x == 0 {
            break;
        }
    }
    0
}

/// # Safety
/// Both must be NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcmp(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: caller contract; strncmp stops at the NUL.
    unsafe { strncmp(a, b, usize::MAX) }
}

/// # Safety
/// `src` must be NUL-terminated and `dest` large enough for it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcpy(dest: *mut u8, src: *const u8) -> *mut u8 {
    let mut i = 0;
    loop {
        // SAFETY: caller contract.
        let c = unsafe { read_volatile(src.add(i)) };
        // SAFETY: caller contract.
        unsafe { *dest.add(i) = c };
        if c == 0 {
            return dest;
        }
        i += 1;
    }
}

/// Copy at most `n` bytes, padding with NULs; no NUL is added when `src` is longer.
///
/// # Safety
/// `dest` must be writable for `n` bytes; `src` readable up to `n` or its NUL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut ended = false;
    for i in 0..n {
        // SAFETY: caller contract.
        let c = if ended { 0 } else { unsafe { read_volatile(src.add(i)) } };
        ended |= c == 0;
        // SAFETY: caller contract.
        unsafe { *dest.add(i) = c };
    }
    dest
}

/// # Safety
/// `s` must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strchr(s: *const u8, c: i32) -> *mut u8 {
    let c = c as u8;
    let mut i = 0;
    loop {
        // SAFETY: caller contract.
        let x = unsafe { read_volatile(s.add(i)) };
        if x == c {
            // SAFETY: inside the string.
            return unsafe { s.add(i) }.cast_mut();
        }
        if x == 0 {
            return ptr::null_mut();
        }
        i += 1;
    }
}

/// # Safety
/// `s` must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strrchr(s: *const u8, c: i32) -> *mut u8 {
    let c = c as u8;
    let mut found = ptr::null_mut();
    let mut i = 0;
    loop {
        // SAFETY: caller contract.
        let x = unsafe { read_volatile(s.add(i)) };
        if x == c {
            // SAFETY: inside the string.
            found = unsafe { s.add(i) }.cast_mut();
        }
        if x == 0 {
            return found;
        }
        i += 1;
    }
}

/// Whether byte `c` is in the NUL-terminated `set`.
///
/// # Safety
/// `set` must be NUL-terminated.
unsafe fn in_set(set: *const u8, c: u8) -> bool {
    let mut i = 0;
    loop {
        // SAFETY: caller contract.
        let x = unsafe { read_volatile(set.add(i)) };
        if x == 0 {
            return false;
        }
        if x == c {
            return true;
        }
        i += 1;
    }
}

/// # Safety
/// Both must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strspn(s: *const u8, accept: *const u8) -> usize {
    let mut i = 0;
    // SAFETY: caller contract.
    unsafe {
        while read_volatile(s.add(i)) != 0 && in_set(accept, *s.add(i)) {
            i += 1;
        }
    }
    i
}

/// # Safety
/// Both must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcspn(s: *const u8, reject: *const u8) -> usize {
    let mut i = 0;
    // SAFETY: caller contract.
    unsafe {
        while read_volatile(s.add(i)) != 0 && !in_set(reject, *s.add(i)) {
            i += 1;
        }
    }
    i
}

/// # Safety
/// Both must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strpbrk(s: *const u8, accept: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe {
        let n = strcspn(s, accept);
        if *s.add(n) == 0 { ptr::null_mut() } else { s.add(n).cast_mut() }
    }
}

/// # Safety
/// Both must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strstr(haystack: *const u8, needle: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe {
        let n = strlen(needle.cast());
        if n == 0 {
            return haystack.cast_mut();
        }
        let mut i = 0;
        while read_volatile(haystack.add(i)) != 0 {
            if strncmp(haystack.add(i), needle, n) == 0 {
                return haystack.add(i).cast_mut();
            }
            i += 1;
        }
    }
    ptr::null_mut()
}

/// # Safety
/// `s` must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _strdup(s: *const u8) -> *mut u8 {
    if s.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: caller contract; the copy has room for the string and its NUL.
    unsafe {
        let n = strlen(s.cast()) + 1;
        let copy = heap::alloc(n, false).cast::<u8>();
        if !copy.is_null() {
            ptr::copy_nonoverlapping(s, copy, n);
        }
        copy
    }
}

// ---- character classes ----

const UPPER: i32 = 0x1;
const LOWER: i32 = 0x2;
const DIGIT: i32 = 0x4;
const SPACE: i32 = 0x8;
const PUNCT: i32 = 0x10;
const CONTROL: i32 = 0x20;
const BLANK: i32 = 0x40;
const HEX: i32 = 0x80;

/// msvcrt's class bits for `c` in the "C" locale; 0 outside 0..=127 and for EOF.
fn class(c: i32) -> i32 {
    let Ok(b) = u8::try_from(c) else { return 0 };
    match b {
        b'A'..=b'F' => UPPER | HEX,
        b'G'..=b'Z' => UPPER,
        b'a'..=b'f' => LOWER | HEX,
        b'g'..=b'z' => LOWER,
        b'0'..=b'9' => DIGIT | HEX,
        b' ' => SPACE | BLANK,
        b'\t' => SPACE | CONTROL | BLANK,
        b'\n' | 0x0B | 0x0C | b'\r' => SPACE | CONTROL,
        0..=0x1F | 0x7F => CONTROL,
        0x21..=0x7E => PUNCT,
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn isalpha(c: i32) -> i32 {
    class(c) & (UPPER | LOWER)
}

#[unsafe(no_mangle)]
pub extern "C" fn isalnum(c: i32) -> i32 {
    class(c) & (UPPER | LOWER | DIGIT)
}

#[unsafe(no_mangle)]
pub extern "C" fn isspace(c: i32) -> i32 {
    class(c) & SPACE
}

#[unsafe(no_mangle)]
pub extern "C" fn isxdigit(c: i32) -> i32 {
    class(c) & HEX
}

#[unsafe(no_mangle)]
pub extern "C" fn isdigit(c: i32) -> i32 {
    class(c) & DIGIT
}

#[unsafe(no_mangle)]
pub extern "C" fn isprint(c: i32) -> i32 {
    if c == i32::from(b' ') { BLANK } else { class(c) & (UPPER | LOWER | DIGIT | PUNCT) }
}

#[unsafe(no_mangle)]
pub extern "C" fn tolower(c: i32) -> i32 {
    if class(c) & UPPER != 0 { c + 32 } else { c }
}

#[unsafe(no_mangle)]
pub extern "C" fn toupper(c: i32) -> i32 {
    if class(c) & LOWER != 0 { c - 32 } else { c }
}

// ---- number conversion ----

/// Parse an integer as strtol does: whitespace, a sign, an optional 0x or 0 prefix
/// by base. Returns (negative, magnitude saturated at u64::MAX with an overflow
/// flag, end). `end` is `s` when no digits were found.
///
/// # Safety
/// `s` must be NUL-terminated.
unsafe fn parse_integer(s: *const u8, base: i32) -> Option<(bool, u64, bool, *const u8)> {
    if base != 0 && !(2..=36).contains(&base) {
        set_errno(EINVAL);
        return None;
    }
    // SAFETY: caller contract throughout; reads stop at the NUL.
    unsafe {
        let mut p = s;
        while isspace(i32::from(*p)) != 0 {
            p = p.add(1);
        }
        let negative = *p == b'-';
        if *p == b'-' || *p == b'+' {
            p = p.add(1);
        }
        let mut base = base as u64;
        let hex_prefix = *p == b'0' && (*p.add(1) | 0x20) == b'x' && (*p.add(2) as char).is_ascii_hexdigit();
        if (base == 0 || base == 16) && hex_prefix {
            p = p.add(2);
            base = 16;
        } else if base == 0 {
            base = if *p == b'0' { 8 } else { 10 };
        }
        let start = p;
        let (mut value, mut overflow) = (0u64, false);
        while let Some(d) = (*p as char).to_digit(36).map(u64::from).filter(|&d| d < base) {
            match value.checked_mul(base).and_then(|v| v.checked_add(d)) {
                Some(v) => value = v,
                None => {
                    overflow = true;
                    value = u64::MAX;
                }
            }
            p = p.add(1);
        }
        if p == start {
            return Some((false, 0, false, s));
        }
        Some((negative, value, overflow, p))
    }
}

/// # Safety
/// `end` must be null or writable.
unsafe fn set_end(end: *mut *mut u8, at: *const u8) {
    if !end.is_null() {
        // SAFETY: caller contract.
        unsafe { *end = at.cast_mut() };
    }
}

/// A signed conversion clamped to `[min, max]`.
///
/// # Safety
/// `s` must be NUL-terminated; `end` null or writable.
unsafe fn signed(s: *const u8, end: *mut *mut u8, base: i32, min: i64, max: i64) -> i64 {
    // SAFETY: caller contract.
    let Some((negative, magnitude, overflow, stop)) = (unsafe { parse_integer(s, base) }) else {
        // SAFETY: caller contract.
        unsafe { set_end(end, s) };
        return 0;
    };
    // SAFETY: caller contract.
    unsafe { set_end(end, stop) };
    let limit = if negative { min.unsigned_abs() } else { max as u64 };
    if overflow || magnitude > limit {
        set_errno(ERANGE);
        return if negative { min } else { max };
    }
    if negative { (magnitude as i64).wrapping_neg() } else { magnitude as i64 }
}

/// An unsigned conversion: a minus sign negates in the unsigned type.
///
/// # Safety
/// `s` must be NUL-terminated; `end` null or writable.
unsafe fn unsigned(s: *const u8, end: *mut *mut u8, base: i32, max: u64) -> u64 {
    // SAFETY: caller contract.
    let Some((negative, magnitude, overflow, stop)) = (unsafe { parse_integer(s, base) }) else {
        // SAFETY: caller contract.
        unsafe { set_end(end, s) };
        return 0;
    };
    // SAFETY: caller contract.
    unsafe { set_end(end, stop) };
    if overflow || magnitude > max {
        set_errno(ERANGE);
        return max;
    }
    if negative { magnitude.wrapping_neg() & max } else { magnitude }
}

/// # Safety
/// `s` must be NUL-terminated; `end` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtol(s: *const u8, end: *mut *mut u8, base: i32) -> i32 {
    // SAFETY: caller contract.
    unsafe { signed(s, end, base, i64::from(i32::MIN), i64::from(i32::MAX)) as i32 }
}

/// # Safety
/// `s` must be NUL-terminated; `end` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtoul(s: *const u8, end: *mut *mut u8, base: i32) -> u32 {
    // SAFETY: caller contract.
    unsafe { unsigned(s, end, base, u64::from(u32::MAX)) as u32 }
}

/// # Safety
/// `s` must be NUL-terminated; `end` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _strtoi64(s: *const u8, end: *mut *mut u8, base: i32) -> i64 {
    // SAFETY: caller contract.
    unsafe { signed(s, end, base, i64::MIN, i64::MAX) }
}

/// # Safety
/// `s` must be NUL-terminated; `end` null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _strtoui64(s: *const u8, end: *mut *mut u8, base: i32) -> u64 {
    // SAFETY: caller contract.
    unsafe { unsigned(s, end, base, u64::MAX) }
}

/// # Safety
/// `s` must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn atoi(s: *const u8) -> i32 {
    // SAFETY: caller contract. Out of range values are undefined in C; strtol clamps.
    unsafe { strtol(s, ptr::null_mut(), 10) }
}

/// Decimal floating point: whitespace, sign, digits with an optional point, an
/// optional exponent. No hexadecimal, infinity or NaN forms, as in msvcrt.
///
/// # Safety
/// `s` must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn atof(s: *const u8) -> f64 {
    // SAFETY: caller contract; reads stop at the NUL.
    unsafe {
        let mut p = s;
        while isspace(i32::from(*p)) != 0 {
            p = p.add(1);
        }
        let start = p;
        let digit = |p: *const u8| (*p).is_ascii_digit();
        if *p == b'+' || *p == b'-' {
            p = p.add(1);
        }
        let mut digits = 0;
        while digit(p) {
            p = p.add(1);
            digits += 1;
        }
        if *p == b'.' {
            p = p.add(1);
            while digit(p) {
                p = p.add(1);
                digits += 1;
            }
        }
        if digits == 0 {
            return 0.0;
        }
        if (*p | 0x20) == b'e' {
            let mut q = p.add(1);
            if *q == b'+' || *q == b'-' {
                q = q.add(1);
            }
            if digit(q) {
                while digit(q) {
                    q = q.add(1);
                }
                p = q;
            }
        }
        let text = core::slice::from_raw_parts(start, p.offset_from(start) as usize);
        core::str::from_utf8(text).ok().and_then(|t| t.parse::<f64>().ok()).unwrap_or(0.0)
    }
}
