// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! The printf format engine, over a Windows va_list: a pointer to the arguments in
//! memory. On x64 each takes an 8-byte slot (doubles as their bits). On x86 each
//! takes 4 bytes, except doubles and 64-bit integers, which take 8.
//!
//! Original, from the C standard and Microsoft's documentation of the format
//! specification syntax, including its size prefixes (I, I32, I64, h, l, ll) and
//! its %p (uppercase hex, two digits per pointer byte). Floating point follows what msvcrt prints on
//! Windows (tests/programs/crt_printf.c): 17 correctly rounded significant digits,
//! then zeros; rounding half up from those digits; exponents of at least three
//! digits; infinities and NaNs as `1.#INF`, `-1.#IND`, `1.#QNAN`. %n is not
//! implemented; %S, %ls and %C are ASCII only.

use core::fmt::Write;

use crate::not_implemented;

pub trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

struct Args(*const u8);

/// Bytes in a pointer, and in the size prefixes that follow it (I, z, t).
const POINTER: usize = size_of::<usize>();

impl Args {
    /// Take `bytes` bytes (4 or 8), zero-extended.
    ///
    /// # Safety
    /// The va_list must have another argument of that size.
    unsafe fn take(&mut self, bytes: usize) -> u64 {
        // On x64 every argument has an 8-byte slot, whatever its size.
        let slot = bytes.max(POINTER);
        // SAFETY: caller contract.
        unsafe {
            let v = if bytes == 8 { core::ptr::read_unaligned(self.0.cast::<u64>()) } else { u64::from(core::ptr::read_unaligned(self.0.cast::<u32>())) };
            self.0 = self.0.add(slot);
            v
        }
    }

    /// An integer argument of `size` bits: 64, or anything narrower (promoted to int).
    ///
    /// # Safety
    /// As for [`Args::take`].
    unsafe fn int(&mut self, size: u32) -> u64 {
        // SAFETY: caller contract.
        unsafe { self.take(if size == 64 { 8 } else { 4 }) }
    }

    /// A pointer argument.
    ///
    /// # Safety
    /// As for [`Args::take`].
    unsafe fn pointer(&mut self) -> u64 {
        // SAFETY: caller contract.
        unsafe { self.take(POINTER) }
    }

    /// A double argument, as its bits.
    ///
    /// # Safety
    /// As for [`Args::take`].
    unsafe fn double(&mut self) -> u64 {
        // SAFETY: caller contract.
        unsafe { self.take(8) }
    }
}

#[derive(Default)]
struct Spec {
    left: bool,
    plus: bool,
    space: bool,
    alt: bool,
    zero: bool,
    width: usize,
    precision: Option<usize>,
}

/// A fixed buffer that core::fmt writes into.
struct Buf {
    bytes: [u8; 1024],
    len: usize,
}

impl Buf {
    fn new() -> Self {
        Self { bytes: [0; 1024], len: 0 }
    }
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
    fn push(&mut self, c: u8) {
        if let Some(b) = self.bytes.get_mut(self.len) {
            *b = c;
            self.len += 1;
        }
    }
}

impl Write for Buf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        self.bytes.get_mut(self.len..end).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

fn pad(out: &mut dyn Sink, c: u8, n: usize) {
    for _ in 0..n {
        out.put(&[c]);
    }
}

/// Emit `prefix` (sign or 0x) and `body` padded to the width.
fn emit(out: &mut dyn Sink, spec: &Spec, prefix: &[u8], body: &[u8], zero_pad: bool) {
    let len = prefix.len() + body.len();
    let fill = spec.width.saturating_sub(len);
    if spec.left {
        out.put(prefix);
        out.put(body);
        pad(out, b' ', fill);
    } else if zero_pad {
        out.put(prefix);
        pad(out, b'0', fill);
        out.put(body);
    } else {
        pad(out, b' ', fill);
        out.put(prefix);
        out.put(body);
    }
}

fn integer(out: &mut dyn Sink, spec: &Spec, value: u64, negative: bool, base: u64, upper: bool, conv: u8) {
    let mut digits = [0u8; 24];
    let mut n = 0;
    let mut v = value;
    let table = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    while v > 0 {
        digits[n] = table[(v % base) as usize];
        v /= base;
        n += 1;
    }
    let min = spec.precision.unwrap_or(1);
    let mut body = Buf::new();
    for _ in n..min {
        let _ = body.write_str("0");
    }
    if conv == b'o' && spec.alt && (n >= min) && value != 0 {
        let _ = body.write_str("0");
    }
    for i in (0..n).rev() {
        body.bytes[body.len] = digits[i];
        body.len += 1;
    }
    let prefix: &[u8] = if negative {
        b"-"
    } else if matches!(conv, b'd' | b'i') && spec.plus {
        b"+"
    } else if matches!(conv, b'd' | b'i') && spec.space {
        b" "
    } else if spec.alt && value != 0 && conv == b'x' {
        b"0x"
    } else if spec.alt && value != 0 && conv == b'X' {
        b"0X"
    } else {
        b""
    };
    emit(out, spec, prefix, body.as_bytes(), spec.zero && !spec.left && spec.precision.is_none());
}

/// Remove trailing zeros after a decimal point, and the point if nothing follows.
fn strip_zeros(buf: &mut Buf) {
    let s = &buf.bytes[..buf.len];
    let mantissa_end = s.iter().position(|&c| c == b'e' || c == b'E').unwrap_or(s.len());
    if !s[..mantissa_end].contains(&b'.') {
        return;
    }
    let mut end = mantissa_end;
    while s[end - 1] == b'0' {
        end -= 1;
    }
    if s[end - 1] == b'.' {
        end -= 1;
    }
    let tail = mantissa_end..buf.len;
    let tail_len = tail.len();
    buf.bytes.copy_within(tail, end);
    buf.len = end + tail_len;
}

/// A decimal digit string: the value is `d[0].d[1]d[2]... x 10^exp`, digits past
/// `n` are zero. msvcrt's infinities and NaNs are strings like `1#INF` here, so its
/// printing and "rounding" of them fall out of the same code.
struct Digits {
    d: [u8; 24],
    n: usize,
    exp: i32,
}

impl Digits {
    fn at(&self, i: i32) -> u8 {
        usize::try_from(i).ok().filter(|&i| i < self.n).map_or(b'0', |i| self.d[i])
    }

    /// The 17 significant digits msvcrt works from, correctly rounded.
    fn of(v: f64) -> Self {
        let mut digits = Self { d: [b'0'; 24], n: 0, exp: 0 };
        if v == 0.0 {
            return digits;
        }
        let mut raw = Buf::new();
        let _ = write!(raw, "{v:.16e}");
        let text = raw.as_bytes();
        let e = text.iter().position(|&c| c == b'e').unwrap_or(text.len());
        for &c in text[..e].iter().filter(|c| c.is_ascii_digit()) {
            digits.d[digits.n] = c;
            digits.n += 1;
        }
        digits.exp = core::str::from_utf8(&text[e + 1..]).ok().and_then(|x| x.parse().ok()).unwrap_or(0);
        digits
    }

    /// msvcrt's text for an infinity or NaN: `#IND` is the x64 default NaN (sign
    /// set, quiet bit only), other quiet NaNs are `#QNAN`, signaling ones `#SNAN`.
    fn special(v: f64) -> Self {
        let bits = v.to_bits();
        let mantissa = bits & ((1 << 52) - 1);
        let text: &[u8] = if v.is_infinite() {
            b"1#INF"
        } else if v.is_sign_negative() && mantissa == 1 << 51 {
            b"1#IND"
        } else if mantissa & (1 << 51) != 0 {
            b"1#QNAN"
        } else {
            b"1#SNAN"
        };
        let mut digits = Self { d: [b'0'; 24], n: text.len(), exp: 0 };
        digits.d[..text.len()].copy_from_slice(text);
        digits
    }

    /// Keep `k` leading digits, rounding half up on the next one as msvcrt does
    /// (a letter just moves to the next letter).
    fn round(&mut self, k: i32) {
        if k >= self.n as i32 {
            return;
        }
        if k < 0 {
            self.n = 0;
            return;
        }
        let k = k as usize;
        let up = self.d[k] >= b'5';
        self.n = k;
        if !up {
            return;
        }
        let mut i = k;
        loop {
            if i == 0 {
                // Carried out of the first digit: 9.99 becomes 10.0.
                self.d.copy_within(0..k, 1);
                self.d[0] = b'1';
                self.n = k + 1;
                self.exp += 1;
                return;
            }
            i -= 1;
            if self.d[i] == b'9' {
                self.d[i] = b'0';
            } else {
                self.d[i] += 1;
                self.n = k;
                return;
            }
        }
    }

    fn fixed(&mut self, precision: usize, alt: bool, out: &mut Buf) {
        self.round(self.exp + 1 + precision as i32);
        if self.exp >= 0 {
            for i in 0..=self.exp {
                out.push(self.at(i));
            }
        } else {
            out.push(b'0');
        }
        if precision > 0 || alt {
            out.push(b'.');
        }
        for j in 1..=precision as i32 {
            out.push(self.at(self.exp + j));
        }
    }

    fn exponential(&mut self, precision: usize, alt: bool, upper: bool, out: &mut Buf) {
        self.round(precision as i32 + 1);
        out.push(self.at(0));
        if precision > 0 || alt {
            out.push(b'.');
        }
        for j in 1..=precision as i32 {
            out.push(self.at(j));
        }
        out.push(if upper { b'E' } else { b'e' });
        // An all-zero value has exponent 0.
        let exp = if self.n == 0 || self.d[..self.n].iter().all(|&c| c == b'0') { 0 } else { self.exp };
        out.push(if exp < 0 { b'-' } else { b'+' });
        let _ = write!(out, "{:03}", exp.unsigned_abs());
    }
}

fn float(out: &mut dyn Sink, spec: &Spec, value: f64, conv: u8) {
    let negative = value.is_sign_negative();
    let mut digits = if value.is_finite() { Digits::of(value.abs()) } else { Digits::special(value) };
    let mut precision = spec.precision.unwrap_or(6);
    if precision > MAX_PRECISION {
        not_implemented("msvcrt printf of a float with a precision over 512");
        precision = MAX_PRECISION;
    }
    let upper = conv.is_ascii_uppercase();
    let mut body = Buf::new();
    match conv | 0x20 {
        b'f' => digits.fixed(precision, spec.alt, &mut body),
        b'e' => digits.exponential(precision, spec.alt, upper, &mut body),
        _ => {
            // %g: with P significant digits and X the exponent they give, P > X >= -4
            // prints as %f with P - 1 - X decimals, otherwise as %e with P - 1.
            let p = precision.max(1);
            digits.round(p as i32);
            let x = digits.exp;
            if (p as i32) > x && x >= -4 {
                digits.fixed((p as i32 - 1 - x) as usize, spec.alt, &mut body);
            } else {
                digits.exponential(p - 1, spec.alt, upper, &mut body);
            }
            if !spec.alt {
                strip_zeros(&mut body);
            }
        }
    }
    let prefix: &[u8] = if negative {
        b"-"
    } else if spec.plus {
        b"+"
    } else if spec.space {
        b" "
    } else {
        b""
    };
    emit(out, spec, prefix, body.as_bytes(), spec.zero && !spec.left);
}

/// Bathyal's limit, which keeps a float's text within `Buf`.
const MAX_PRECISION: usize = 512;

/// Format `format` with `args` into `out`.
///
/// # Safety
/// `format` must be NUL-terminated and `args` hold every argument it names.
pub unsafe fn format(out: &mut dyn Sink, format: *const u8, args: *const u8) {
    let mut args = Args(args);
    let mut p = format;
    // SAFETY: caller contract throughout; reads stop at the NUL.
    unsafe {
        loop {
            let start = p;
            while *p != 0 && *p != b'%' {
                p = p.add(1);
            }
            if p > start {
                out.put(core::slice::from_raw_parts(start, p.offset_from(start) as usize));
            }
            if *p == 0 {
                return;
            }
            p = p.add(1);
            let mut spec = Spec::default();
            loop {
                match *p {
                    b'-' => spec.left = true,
                    b'+' => spec.plus = true,
                    b' ' => spec.space = true,
                    b'#' => spec.alt = true,
                    b'0' => spec.zero = true,
                    _ => break,
                }
                p = p.add(1);
            }
            if *p == b'*' {
                let w = args.int(32) as i32;
                if w < 0 {
                    spec.left = true;
                }
                spec.width = w.unsigned_abs() as usize;
                p = p.add(1);
            } else {
                while (*p).is_ascii_digit() {
                    spec.width = spec.width * 10 + usize::from(*p - b'0');
                    p = p.add(1);
                }
            }
            if *p == b'.' {
                p = p.add(1);
                let mut precision = 0usize;
                if *p == b'*' {
                    let v = args.int(32) as i32;
                    p = p.add(1);
                    spec.precision = usize::try_from(v).ok();
                } else {
                    while (*p).is_ascii_digit() {
                        precision = precision * 10 + usize::from(*p - b'0');
                        p = p.add(1);
                    }
                    spec.precision = Some(precision);
                }
            }
            // Size: 64-bit (ll, I64, j), pointer-sized (I, z, t), 32-bit (l, I32),
            // 16 (h), 8 (hh).
            let mut size = 32;
            let mut wide = false;
            match *p {
                b'l' if *p.add(1) == b'l' => {
                    size = 64;
                    p = p.add(2);
                }
                b'l' | b'w' => {
                    wide = true;
                    p = p.add(1);
                }
                b'h' if *p.add(1) == b'h' => {
                    size = 8;
                    p = p.add(2);
                }
                b'h' => {
                    size = 16;
                    p = p.add(1);
                }
                b'I' if *p.add(1) == b'6' && *p.add(2) == b'4' => {
                    size = 64;
                    p = p.add(3);
                }
                b'I' if *p.add(1) == b'3' && *p.add(2) == b'2' => {
                    p = p.add(3);
                }
                b'j' => {
                    size = 64;
                    p = p.add(1);
                }
                b'I' | b'z' | b't' => {
                    size = 8 * POINTER as u32;
                    p = p.add(1);
                }
                b'L' => p = p.add(1),
                _ => {}
            }
            let conv = *p;
            if conv == 0 {
                return;
            }
            p = p.add(1);
            let truncate = |v: u64| match size {
                8 => v & 0xFF,
                16 => v & 0xFFFF,
                32 => v & 0xFFFF_FFFF,
                _ => v,
            };
            let sign_extend = |v: u64| -> i64 {
                match size {
                    8 => i64::from(v as i8),
                    16 => i64::from(v as i16),
                    32 => i64::from(v as i32),
                    _ => v as i64,
                }
            };
            match conv {
                b'd' | b'i' => {
                    let v = sign_extend(args.int(size));
                    integer(out, &spec, v.unsigned_abs(), v < 0, 10, false, conv);
                }
                b'u' => integer(out, &spec, truncate(args.int(size)), false, 10, false, conv),
                b'o' => integer(out, &spec, truncate(args.int(size)), false, 8, false, conv),
                b'x' | b'X' => integer(out, &spec, truncate(args.int(size)), false, 16, conv == b'X', conv),
                b'p' => {
                    let spec = Spec { precision: Some(2 * POINTER), ..spec };
                    integer(out, &spec, args.pointer(), false, 16, true, b'p');
                }
                b'c' | b'C' => {
                    let c = args.int(32);
                    let byte = if (conv == b'C' || wide) && c >= 0x80 { b'?' } else { c as u8 };
                    emit(out, &spec, b"", &[byte], false);
                }
                b's' | b'S' => {
                    let ptr = args.pointer();
                    let limit = spec.precision.unwrap_or(usize::MAX);
                    let mut body = [0u8; 256];
                    if conv == b'S' || wide {
                        let s = if ptr == 0 { c"(null)".as_ptr().cast::<u8>() } else { core::ptr::null() };
                        if ptr == 0 {
                            let n = crate::string::strlen(s.cast()).min(limit);
                            emit(out, &spec, b"", core::slice::from_raw_parts(s, n), false);
                        } else {
                            // Narrow a UTF-16 string, ASCII only, in pieces.
                            let w = ptr as *const u16;
                            let mut len = 0;
                            while len < limit && *w.add(len) != 0 {
                                len += 1;
                            }
                            if !spec.left {
                                pad(out, b' ', spec.width.saturating_sub(len));
                            }
                            let mut i = 0;
                            while i < len {
                                let n = (len - i).min(body.len());
                                for (j, b) in body[..n].iter_mut().enumerate() {
                                    let u = *w.add(i + j);
                                    *b = if u < 0x80 { u as u8 } else { b'?' };
                                }
                                out.put(&body[..n]);
                                i += n;
                            }
                            if spec.left {
                                pad(out, b' ', spec.width.saturating_sub(len));
                            }
                        }
                    } else {
                        let s = if ptr == 0 { c"(null)".as_ptr().cast::<u8>() } else { ptr as *const u8 };
                        let mut n = 0;
                        while n < limit && *s.add(n) != 0 {
                            n += 1;
                        }
                        emit(out, &spec, b"", core::slice::from_raw_parts(s, n), false);
                    }
                }
                b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => float(out, &spec, f64::from_bits(args.double()), conv),
                b'%' => out.put(b"%"),
                b'n' => {
                    not_implemented("msvcrt printf %n");
                    let _ = args.pointer();
                }
                _ => {
                    not_implemented("msvcrt printf conversion");
                    return;
                }
            }
        }
    }
}
