// SPDX-License-Identifier: GPL-3.0-or-later
//! Exceptions for 32-bit (WoW64) threads: the x86 CONTEXT and EXCEPTION_RECORD.
//!
//! Original, written from the documented layouts of WOW64_CONTEXT,
//! WOW64_FLOATING_SAVE_AREA and EXCEPTION_RECORD32 (windows-sys metadata) and the
//! FSAVE and FXSAVE formats in the Intel SDM. nt converts these, not the i686 ntdll:
//! windows-sys has no x64 CONTEXT when built for x86, so the guest could only reach
//! one through hand-written offsets. The 32-bit layouts are available here, at any
//! target.

use platform::GuestContext;
use windows_sys::Win32::System::Diagnostics::Debug::{
    EXCEPTION_RECORD, EXCEPTION_RECORD32, WOW64_CONTEXT, WOW64_CONTEXT_CONTROL, WOW64_CONTEXT_EXTENDED_REGISTERS,
    WOW64_CONTEXT_FLOATING_POINT, WOW64_CONTEXT_INTEGER, WOW64_FLOATING_SAVE_AREA,
};

/// `ContextFlags` of a 32-bit fault's context: CONTEXT_i386 with control,
/// integer, segment, floating point, debug and extended register state. Not
/// confirmed on Windows yet: tests/programs/seh_vectored.c prints it.
pub const FAULT_CONTEXT_FLAGS: u32 = 0x0001_003f;

/// Selectors a WoW64 thread runs with on Windows: the 32-bit user code selector
/// (Linux uses the same value), the flat data selector, and FS for the 32-bit TEB.
/// Reported for code that inspects a context; guest code cannot change them.
const SEG_CS: u32 = 0x23;
const SEG_DATA: u32 = 0x2b;
const SEG_FS: u32 = 0x53;

// FXSAVE image offsets. The host saves the 64-bit format, where the instruction and
// data pointers are 8 bytes; the 32-bit format a WoW64 context carries has a 4-byte
// offset followed by a selector instead.
const FX_FCW: usize = 0;
const FX_FSW: usize = 2;
const FX_FTW: usize = 4;
const FX_FOP: usize = 6;
const FX_FIP: usize = 8;
const FX_FCS: usize = 12;
const FX_FDP: usize = 16;
const FX_FDS: usize = 20;
const FX_ST0: usize = 32;
/// Bytes of one x87 register: a 64-bit significand and a 16-bit sign and exponent.
const ST_BYTES: usize = 10;

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn put_u16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// The full two-bit tag of each physical x87 register, from the abridged FXSAVE tag
/// byte and the register contents: 0 valid, 1 zero, 2 special, 3 empty.
fn full_tag(fx: &[u8; 512]) -> u16 {
    let abridged = fx[FX_FTW];
    let top = (u16_at(fx, FX_FSW) >> 11) & 7;
    let mut tag = 0u16;
    for physical in 0..8u16 {
        let t = if abridged & (1 << physical) == 0 {
            3
        } else {
            // FXSAVE stores registers in stack order: ST(i) is physical (top + i) % 8.
            let st = usize::from((physical + 8 - top) & 7);
            let reg = &fx[FX_ST0 + 16 * st..];
            let significand = u64::from_le_bytes(reg[..8].try_into().unwrap());
            match u16_at(reg, 8) & 0x7fff {
                0x7fff => 2,
                0 if significand == 0 => 1,
                0 => 2,
                _ if significand >> 63 == 0 => 2,
                _ => 0,
            }
        };
        tag |= t << (2 * physical);
    }
    tag
}

/// The FSAVE area of a WoW64 context, from the host's FXSAVE image.
fn float_save(fx: &[u8; 512]) -> WOW64_FLOATING_SAVE_AREA {
    let mut f = WOW64_FLOATING_SAVE_AREA {
        ControlWord: u32::from(u16_at(fx, FX_FCW)),
        StatusWord: u32::from(u16_at(fx, FX_FSW)),
        TagWord: u32::from(full_tag(fx)),
        ErrorOffset: u32_at(fx, FX_FIP),
        ErrorSelector: SEG_CS | (u32::from(u16_at(fx, FX_FOP)) << 16),
        DataOffset: u32_at(fx, FX_FDP),
        DataSelector: SEG_DATA,
        RegisterArea: [0; 80],
        Cr0NpxState: 0,
    };
    for st in 0..8 {
        f.RegisterArea[ST_BYTES * st..ST_BYTES * (st + 1)].copy_from_slice(&fx[FX_ST0 + 16 * st..FX_ST0 + 16 * st + ST_BYTES]);
    }
    f
}

/// Put an FSAVE area's x87 state into an FXSAVE image, keeping MXCSR and the XMM
/// registers.
fn apply_float_save(f: &WOW64_FLOATING_SAVE_AREA, fx: &mut [u8; 512]) {
    put_u16(fx, FX_FCW, f.ControlWord as u16);
    put_u16(fx, FX_FSW, f.StatusWord as u16);
    let mut abridged = 0u8;
    for physical in 0..8 {
        if (f.TagWord >> (2 * physical)) & 3 != 3 {
            abridged |= 1 << physical;
        }
    }
    fx[FX_FTW] = abridged;
    put_u16(fx, FX_FOP, (f.ErrorSelector >> 16) as u16);
    fx[FX_FIP..FX_FIP + 8].copy_from_slice(&u64::from(f.ErrorOffset).to_le_bytes());
    fx[FX_FDP..FX_FDP + 8].copy_from_slice(&u64::from(f.DataOffset).to_le_bytes());
    for st in 0..8 {
        let reg = &mut fx[FX_ST0 + 16 * st..FX_ST0 + 16 * (st + 1)];
        reg.fill(0);
        reg[..ST_BYTES].copy_from_slice(&f.RegisterArea[ST_BYTES * st..ST_BYTES * (st + 1)]);
    }
}

/// The 32-bit FXSAVE format of the host's 64-bit image: the pointers' upper halves
/// become the code and data selectors.
fn fxsave32(fx: &[u8; 512]) -> [u8; 512] {
    let mut out = *fx;
    put_u32(&mut out, FX_FCS, SEG_CS);
    put_u32(&mut out, FX_FDS, SEG_DATA);
    out
}

/// The host's 64-bit FXSAVE format of a 32-bit image: the pointers are zero-extended.
fn fxsave64(fx: &[u8; 512]) -> [u8; 512] {
    let mut out = *fx;
    put_u32(&mut out, FX_FCS, 0);
    put_u32(&mut out, FX_FDS, 0);
    out
}

/// A WoW64 context for a 32-bit thread's registers.
pub fn to_wow64(g: &GuestContext) -> WOW64_CONTEXT {
    let r = |i: usize| g.gpr[i] as u32;
    WOW64_CONTEXT {
        ContextFlags: FAULT_CONTEXT_FLAGS,
        FloatSave: float_save(&g.fxsave),
        SegGs: SEG_DATA,
        SegFs: SEG_FS,
        SegEs: SEG_DATA,
        SegDs: SEG_DATA,
        Edi: r(7),
        Esi: r(6),
        Ebx: r(3),
        Edx: r(2),
        Ecx: r(1),
        Eax: r(0),
        Ebp: r(5),
        Eip: g.rip as u32,
        SegCs: SEG_CS,
        EFlags: g.rflags as u32,
        Esp: r(4),
        SegSs: SEG_DATA,
        ExtendedRegisters: fxsave32(&g.fxsave),
        ..WOW64_CONTEXT::default()
    }
}

/// Apply the parts of a WoW64 context its `ContextFlags` name, as NtContinue does
/// for a 32-bit thread. Registers are zero-extended. Segment selectors are never
/// taken from the guest: the code selector decides how the host returns to it.
pub fn apply_wow64(c: &WOW64_CONTEXT, g: &mut GuestContext) {
    let flags = c.ContextFlags;
    if flags & WOW64_CONTEXT_INTEGER == WOW64_CONTEXT_INTEGER {
        for (i, v) in [(0, c.Eax), (1, c.Ecx), (2, c.Edx), (3, c.Ebx), (6, c.Esi), (7, c.Edi)] {
            g.gpr[i] = u64::from(v);
        }
    }
    // On x86, ebp belongs to the control registers.
    if flags & WOW64_CONTEXT_CONTROL == WOW64_CONTEXT_CONTROL {
        g.gpr[5] = u64::from(c.Ebp);
        g.gpr[GuestContext::RSP] = u64::from(c.Esp);
        g.rip = u64::from(c.Eip);
        g.rflags = u64::from(c.EFlags);
    }
    if flags & WOW64_CONTEXT_EXTENDED_REGISTERS == WOW64_CONTEXT_EXTENDED_REGISTERS {
        g.fxsave = fxsave64(&c.ExtendedRegisters);
    } else if flags & WOW64_CONTEXT_FLOATING_POINT == WOW64_CONTEXT_FLOATING_POINT {
        apply_float_save(&c.FloatSave, &mut g.fxsave);
    }
}

/// The 32-bit layout of an exception record. Addresses and parameters of a 32-bit
/// thread's exceptions fit in 32 bits.
pub fn record32(r: &EXCEPTION_RECORD) -> EXCEPTION_RECORD32 {
    let mut out = EXCEPTION_RECORD32 {
        ExceptionCode: r.ExceptionCode,
        ExceptionFlags: r.ExceptionFlags,
        ExceptionRecord: 0,
        ExceptionAddress: r.ExceptionAddress as usize as u32,
        NumberParameters: r.NumberParameters,
        ExceptionInformation: [0; 15],
    };
    for (o, &i) in out.ExceptionInformation.iter_mut().zip(r.ExceptionInformation.iter()) {
        *o = i as u32;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Diagnostics::Debug::WOW64_CONTEXT_INTEGER;

    fn sample() -> GuestContext {
        let mut g = GuestContext::default();
        for (i, r) in g.gpr.iter_mut().enumerate() {
            *r = 0xffff_0000_1000_0000 + i as u64;
        }
        g.rip = 0x40_1000;
        g.rflags = 0x246;
        // Two values pushed: TOP = 6. ST(0) = 1.0 (physical 6), ST(1) = 0.0 (physical 7).
        put_u16(&mut g.fxsave, FX_FCW, 0x37f);
        put_u16(&mut g.fxsave, FX_FSW, 6 << 11);
        g.fxsave[FX_FTW] = 0b1100_0000;
        g.fxsave[FX_ST0..FX_ST0 + 8].copy_from_slice(&(1u64 << 63).to_le_bytes());
        put_u16(&mut g.fxsave, FX_ST0 + 8, 0x3fff);
        put_u32(&mut g.fxsave, FX_FIP, 0x40_2000);
        put_u32(&mut g.fxsave, 24, 0x1f80); // MXCSR
        g.fxsave[160] = 0xaa; // xmm0
        g
    }

    #[test]
    fn wow64_context_holds_the_low_halves() {
        let c = to_wow64(&sample());
        assert_eq!((c.Eax, c.Ebx, c.Esp, c.Ebp, c.Edi, c.Eip), (0x1000_0000, 0x1000_0003, 0x1000_0004, 0x1000_0005, 0x1000_0007, 0x40_1000));
        assert_eq!((c.SegCs, c.SegSs, c.SegFs, c.ContextFlags), (0x23, 0x2b, 0x53, FAULT_CONTEXT_FLAGS));
        // Physical 0 to 5 empty, 6 valid, 7 zero.
        assert_eq!(c.FloatSave.TagWord, 0b0100_1111_1111_1111);
        assert_eq!((c.FloatSave.ControlWord, c.FloatSave.ErrorOffset, c.FloatSave.ErrorSelector & 0xffff), (0x37f, 0x40_2000, 0x23));
        assert_eq!(&c.FloatSave.RegisterArea[..10], &[0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f]);
        assert_eq!((u32_at(&c.ExtendedRegisters, FX_FCS), c.ExtendedRegisters[160]), (0x23, 0xaa));
    }

    #[test]
    fn wow64_context_round_trips() {
        let g = sample();
        let mut back = GuestContext::default();
        apply_wow64(&to_wow64(&g), &mut back);
        let low: alloc::vec::Vec<u64> = g.gpr[..8].iter().map(|&r| r & 0xffff_ffff).collect();
        assert_eq!(&back.gpr[..8], &low[..]);
        assert_eq!((back.rip, back.rflags), (g.rip, g.rflags));
        assert_eq!(back.fxsave, g.fxsave);
    }

    #[test]
    fn float_save_alone_keeps_the_xmm_registers() {
        let g = sample();
        let mut c = to_wow64(&g);
        c.ContextFlags = WOW64_CONTEXT_FLOATING_POINT;
        let mut back = GuestContext::default();
        back.fxsave[160] = 0x55;
        back.rip = 9;
        apply_wow64(&c, &mut back);
        assert_eq!((back.fxsave[FX_FTW], back.fxsave[160], back.rip), (0b1100_0000, 0x55, 9));
        assert_eq!(&back.fxsave[FX_ST0..FX_ST0 + 10], &g.fxsave[FX_ST0..FX_ST0 + 10]);
    }

    #[test]
    fn integer_flag_leaves_control_registers() {
        let mut c = to_wow64(&sample());
        c.ContextFlags = WOW64_CONTEXT_INTEGER;
        let mut g = GuestContext { rip: 7, ..GuestContext::default() };
        g.gpr[5] = 0x55;
        apply_wow64(&c, &mut g);
        assert_eq!((g.gpr[3], g.gpr[5], g.rip), (0x1000_0003, 0x55, 7));
    }

    #[test]
    fn record_narrows_addresses_and_parameters() {
        // SAFETY: plain data.
        let mut r: EXCEPTION_RECORD = unsafe { core::mem::zeroed() };
        r.ExceptionCode = 5;
        r.ExceptionAddress = 0x40_1234 as *mut _;
        r.NumberParameters = 2;
        r.ExceptionInformation[1] = 0x50;
        let n = record32(&r);
        assert_eq!((n.ExceptionCode, n.ExceptionAddress, n.NumberParameters, n.ExceptionInformation[1]), (5, 0x40_1234, 2, 0x50));
    }
}
