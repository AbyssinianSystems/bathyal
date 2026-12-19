// SPDX-License-Identifier: GPL-3.0-or-later
//! The printf format engine, over a Windows x64 va_list (a pointer to 8-byte
//! argument slots; doubles travel in them as their bits).
//!
//! Original, from the C standard and Microsoft's documentation of the format
//! specification syntax, including its size prefixes (I, I32, I64, h, l, ll) and
//! its %p (uppercase hex, 16 digits). Floating point uses core's correctly rounded
//! formatting. Infinities, NaNs and %n are not implemented; %S, %ls and %C are
//! ASCII only.

use core::fmt::Write;

use crate::not_implemented;

pub trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

struct Args(*const u64);

impl Args {
    /// # Safety
    /// The va_list must have another argument.
    unsafe fn next(&mut self) -> u64 {
        // SAFETY: caller contract.
        unsafe {
            let v = *self.0;
            self.0 = self.0.add(1);
            v
        }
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
    bytes: [u8; 400],
    len: usize,
}

impl Buf {
    fn new() -> Self {
        Self { bytes: [0; 400], len: 0 }
    }
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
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

/// Rewrite core's exponent ("e5", "e-5") in C's form ("e+05", "e-05").
fn c_exponent(buf: &Buf, upper: bool) -> Buf {
    let s = buf.as_bytes();
    let mut out = Buf::new();
    let Some(e) = s.iter().position(|&c| c == b'e') else {
        let _ = out.write_str(core::str::from_utf8(s).unwrap_or(""));
        return out;
    };
    let _ = out.write_str(core::str::from_utf8(&s[..e]).unwrap_or(""));
    let _ = out.write_str(if upper { "E" } else { "e" });
    let (sign, digits) = if s[e + 1] == b'-' { ("-", &s[e + 2..]) } else { ("+", &s[e + 1..]) };
    let _ = out.write_str(sign);
    if digits.len() < 2 {
        let _ = out.write_str("0");
    }
    let _ = out.write_str(core::str::from_utf8(digits).unwrap_or(""));
    out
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

fn float(out: &mut dyn Sink, spec: &Spec, value: f64, conv: u8) {
    if !value.is_finite() {
        not_implemented("msvcrt printf of an infinity or NaN");
        return;
    }
    let negative = value.is_sign_negative();
    let v = value.abs();
    let precision = spec.precision.unwrap_or(6);
    let upper = conv.is_ascii_uppercase();
    let mut body = Buf::new();
    match conv | 0x20 {
        b'f' => {
            let _ = write!(body, "{v:.precision$}");
        }
        b'e' => {
            let mut raw = Buf::new();
            let _ = write!(raw, "{v:.precision$e}");
            body = c_exponent(&raw, upper);
        }
        _ => {
            // %g: %e's exponent X at precision P - 1 decides: P > X >= -4 uses %f
            // with P - 1 - X digits, otherwise %e with P - 1.
            let p = if precision == 0 { 1 } else { precision };
            let mut raw = Buf::new();
            let _ = write!(raw, "{:.*e}", p - 1, v);
            let e = raw.as_bytes().iter().position(|&c| c == b'e').unwrap();
            let exponent: i32 = core::str::from_utf8(&raw.as_bytes()[e + 1..]).ok().and_then(|x| x.parse().ok()).unwrap_or(0);
            if (p as i32) > exponent && exponent >= -4 {
                let digits = (p as i32 - 1 - exponent) as usize;
                let _ = write!(body, "{v:.digits$}");
            } else {
                body = c_exponent(&raw, upper);
            }
            if !spec.alt {
                strip_zeros(&mut body);
            }
        }
    }
    if spec.alt && precision == 0 && conv | 0x20 != b'g' && !body.as_bytes().contains(&b'.') {
        let _ = body.write_str(".");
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

/// Format `format` with `args` into `out`.
///
/// # Safety
/// `format` must be NUL-terminated and `args` hold every argument it names.
pub unsafe fn format(out: &mut dyn Sink, format: *const u8, args: *const u64) {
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
                let w = args.next() as i32;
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
                    let v = args.next() as i32;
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
            // Size: 64-bit (ll, I64, I, z, j, t), 32-bit (l, I32), 16 (h), 8 (hh).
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
                b'I' | b'z' | b'j' | b't' => {
                    size = 64;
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
                    let v = sign_extend(args.next());
                    integer(out, &spec, v.unsigned_abs(), v < 0, 10, false, conv);
                }
                b'u' => integer(out, &spec, truncate(args.next()), false, 10, false, conv),
                b'o' => integer(out, &spec, truncate(args.next()), false, 8, false, conv),
                b'x' | b'X' => integer(out, &spec, truncate(args.next()), false, 16, conv == b'X', conv),
                b'p' => {
                    let spec = Spec { precision: Some(16), ..spec };
                    integer(out, &spec, args.next(), false, 16, true, b'p');
                }
                b'c' | b'C' => {
                    let c = args.next();
                    let byte = if (conv == b'C' || wide) && c >= 0x80 { b'?' } else { c as u8 };
                    emit(out, &spec, b"", &[byte], false);
                }
                b's' | b'S' => {
                    let ptr = args.next();
                    let limit = spec.precision.unwrap_or(usize::MAX);
                    let mut body = [0u8; 256];
                    if conv == b'S' || wide {
                        let s = if ptr == 0 { c"(null)".as_ptr().cast::<u8>() } else { core::ptr::null() };
                        if ptr == 0 {
                            let n = crate::string::strlen(s).min(limit);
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
                b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => float(out, &spec, f64::from_bits(args.next()), conv),
                b'%' => out.put(b"%"),
                b'n' => {
                    not_implemented("msvcrt printf %n");
                    let _ = args.next();
                }
                _ => {
                    not_implemented("msvcrt printf conversion");
                    return;
                }
            }
        }
    }
}
