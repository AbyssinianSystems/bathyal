// SPDX-License-Identifier: GPL-3.0-or-later
//! Exceptions on the host side: turning a processor fault into a Windows exception
//! record and CONTEXT, and handing both to guest ntdll's dispatcher.
//!
//! Dispatch itself (vectored handlers, frame-based handlers, unwinding, the
//! top-level filter) runs in guest ntdll, as on Windows. The host only delivers: it
//! writes the record and context below the faulting stack pointer and resumes the
//! thread in `BathyalExceptionDispatcher(record, context)`, a Bathyal-private entry
//! point. Windows' `KiUserExceptionDispatcher` has a different, undocumented
//! convention, so Bathyal does not reuse its name.

use core::mem::size_of;
use core::ptr;

use platform::{Access, FaultKind, GuestContext, GuestFault, Platform};

use crate::guest;

use crate::exception32;
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_BREAKPOINT, STATUS_ILLEGAL_INSTRUCTION, STATUS_INTEGER_DIVIDE_BY_ZERO,
};
use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, EXCEPTION_RECORD};

/// `ContextFlags` of a fault's context: CONTEXT_AMD64 with control, integer,
/// segment, floating point and debug register state (observed on Windows 11 via
/// tests/programs/seh_vectored.c).
pub const FAULT_CONTEXT_FLAGS: u32 = 0x0010_001f;
const CONTEXT_CONTROL: u32 = 0x0010_0001;
const CONTEXT_INTEGER: u32 = 0x0010_0002;
const CONTEXT_FLOATING_POINT: u32 = 0x0010_0008;

/// Segment selectors a 64-bit Windows thread runs with. Guest code cannot change
/// them under Bathyal; they are reported for code that inspects a context.
const SEG_CS: u16 = 0x33;
const SEG_DATA: u16 = 0x2b;
const SEG_FS: u16 = 0x53;

/// Offset of MXCSR in the FXSAVE image.
const FXSAVE_MXCSR: usize = 24;

/// The integer registers of a CONTEXT, in x86 numbering (rax first).
fn gprs(c: &mut CONTEXT) -> &mut [u64; 16] {
    // SAFETY: CONTEXT holds Rax through R15 as 16 consecutive u64 fields.
    unsafe { &mut *ptr::addr_of_mut!(c.Rax).cast::<[u64; 16]>() }
}

fn fxsave(c: &mut CONTEXT) -> &mut [u8; 512] {
    // SAFETY: the FltSave union member is the 512-byte FXSAVE image.
    unsafe { &mut *ptr::addr_of_mut!(c.Anonymous).cast::<[u8; 512]>() }
}

/// A Windows CONTEXT for the guest's registers.
pub fn to_windows(g: &GuestContext) -> CONTEXT {
    // SAFETY: plain data; all-zero is valid.
    let mut c: CONTEXT = unsafe { core::mem::zeroed() };
    c.ContextFlags = FAULT_CONTEXT_FLAGS;
    *gprs(&mut c) = g.gpr;
    c.Rip = g.rip;
    c.EFlags = g.rflags as u32;
    (c.SegCs, c.SegDs, c.SegEs, c.SegFs, c.SegGs, c.SegSs) = (SEG_CS, SEG_DATA, SEG_DATA, SEG_FS, SEG_DATA, SEG_DATA);
    *fxsave(&mut c) = g.fxsave;
    c.MxCsr = u32::from_le_bytes(g.fxsave[FXSAVE_MXCSR..FXSAVE_MXCSR + 4].try_into().unwrap());
    c
}

/// Apply the parts of `c` its `ContextFlags` name to `g`, as NtContinue does.
pub fn apply_windows(c: &CONTEXT, g: &mut GuestContext) {
    let mut c = *c;
    let flags = c.ContextFlags;
    if flags & CONTEXT_INTEGER == CONTEXT_INTEGER {
        let rsp = g.gpr[GuestContext::RSP];
        g.gpr = *gprs(&mut c);
        g.gpr[GuestContext::RSP] = rsp;
    }
    if flags & CONTEXT_CONTROL == CONTEXT_CONTROL {
        g.gpr[GuestContext::RSP] = c.Rsp;
        g.rip = c.Rip;
        g.rflags = u64::from(c.EFlags);
    }
    if flags & CONTEXT_FLOATING_POINT == CONTEXT_FLOATING_POINT {
        g.fxsave = *fxsave(&mut c);
    }
}

/// The exception record for a fault, and the context adjusted to where Windows
/// reports it. `None` for faults Bathyal does not translate.
pub fn fault_record(fault: &GuestFault, context: &mut GuestContext) -> Option<EXCEPTION_RECORD> {
    // SAFETY: plain data; all-zero is valid.
    let mut r: EXCEPTION_RECORD = unsafe { core::mem::zeroed() };
    let mut pc = fault.pc;
    let (code, params): (NTSTATUS, &[usize]) = match fault.kind {
        FaultKind::AccessViolation => {
            let access = match fault.access {
                Access::Read => 0,
                Access::Write => 1,
                Access::Execute => 8,
            };
            r.ExceptionInformation[1] = fault.address as usize;
            (STATUS_ACCESS_VIOLATION, &[access])
        }
        FaultKind::IllegalInstruction => (STATUS_ILLEGAL_INSTRUCTION, &[]),
        FaultKind::IntegerDivideByZero => (STATUS_INTEGER_DIVIDE_BY_ZERO, &[]),
        FaultKind::Breakpoint => {
            // Windows reports the int3 itself, with one parameter (0).
            pc -= 1;
            context.rip = pc;
            (STATUS_BREAKPOINT, &[0])
        }
        FaultKind::Other(_) => return None,
    };
    r.ExceptionCode = code;
    r.ExceptionAddress = pc as *mut _;
    r.NumberParameters = if code == STATUS_ACCESS_VIOLATION { 2 } else { params.len() as u32 };
    r.ExceptionInformation[..params.len()].copy_from_slice(params);
    Some(r)
}

/// The stack a guest thread's exceptions are delivered on: `[limit, base)`, from
/// nt's own thread record.
#[derive(Clone, Copy, Debug)]
pub struct Stack {
    pub limit: u64,
    pub base: u64,
}

/// Direction flag in EFLAGS. Windows clears it before a handler runs, so string
/// instructions in the dispatcher go forward whatever the faulting code left.
const EFLAGS_DF: u64 = 0x400;

/// Write `record` and the context of `regs` below the guest's stack pointer and
/// point the guest at `dispatcher(record, context)`, entered as if called. Fails,
/// leaving `regs` alone, if the stack pointer is outside `stack` or the frame does
/// not fit.
///
/// A 64-bit thread gets a CONTEXT and EXCEPTION_RECORD, with the arguments in rcx
/// and rdx below a zero return address and 32 bytes of shadow space. A 32-bit
/// thread (`compat`) gets a WOW64_CONTEXT and EXCEPTION_RECORD32, with the
/// arguments on the stack below a zero return address, as stdcall passes them.
///
/// The frame is written through the platform's guest copy, so a stack the guest
/// unmapped or made read-only fails delivery instead of faulting in Bathyal.
pub fn deliver<P: Platform + ?Sized>(platform: &P, record: &EXCEPTION_RECORD, regs: &mut GuestContext, dispatcher: u64, stack: Stack, compat: bool) -> Result<(), ()> {
    if compat {
        let (record, context) = (exception32::record32(record), exception32::to_wow64(regs));
        place(platform, &record, &context, regs, dispatcher, stack, true)
    } else {
        let context = to_windows(regs);
        place(platform, record, &context, regs, dispatcher, stack, false)
    }
}

/// Where `place` puts a frame: the context, the record, and the stack pointer the
/// dispatcher is entered with.
fn frame_layout(sp: u64, context_size: u64, record_size: u64, stack: Stack, compat: bool) -> Option<(u64, u64, u64)> {
    if sp <= stack.limit || sp > stack.base {
        return None;
    }
    let context_at = sp.checked_sub(context_size)? & !15;
    let record_at = context_at.checked_sub(record_size)? & !15;
    let entry_sp = if compat {
        // The two arguments 16-byte aligned, the return address below them.
        (record_at.checked_sub(8)? & !15).checked_sub(4)?
    } else {
        record_at.checked_sub(0x28)?
    };
    (entry_sp >= stack.limit).then_some((context_at, record_at, entry_sp))
}

fn place<P: Platform + ?Sized, R: Copy, C: Copy>(platform: &P, record: &R, context: &C, regs: &mut GuestContext, dispatcher: u64, stack: Stack, compat: bool) -> Result<(), ()> {
    let mut sp = regs.gpr[GuestContext::RSP];
    if compat {
        // Compatibility mode uses only esp; the upper half is undefined.
        sp &= 0xffff_ffff;
    }
    let (context_at, record_at, entry_sp) = frame_layout(sp, size_of::<C>() as u64, size_of::<R>() as u64, stack, compat).ok_or(())?;
    // frame_layout kept the frame inside the thread's stack.
    guest::write(platform, context_at, *context).map_err(|_| ())?;
    guest::write(platform, record_at, *record).map_err(|_| ())?;
    if compat {
        guest::write(platform, entry_sp, [0, record_at as u32, context_at as u32]).map_err(|_| ())?;
    } else {
        guest::write(platform, entry_sp, 0u64).map_err(|_| ())?;
    }
    regs.gpr[GuestContext::RSP] = entry_sp;
    if !compat {
        regs.gpr[GuestContext::RCX] = record_at;
        regs.gpr[GuestContext::RDX] = context_at;
    }
    regs.rflags &= !EFLAGS_DF;
    regs.rip = dispatcher;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockPlatform;

    #[test]
    fn context_round_trips_through_windows_layout() {
        let mut g = GuestContext::default();
        for (i, r) in g.gpr.iter_mut().enumerate() {
            *r = 0x1000 + i as u64;
        }
        g.rip = 0x4000;
        g.rflags = 0x246;
        g.fxsave[FXSAVE_MXCSR] = 0x80;
        g.fxsave[160] = 0xaa; // xmm0
        let c = to_windows(&g);
        assert_eq!((c.Rax, c.Rbx, c.Rsp, c.R15, c.Rip, c.MxCsr), (0x1000, 0x1003, 0x1004, 0x100f, 0x4000, 0x80));
        let mut back = GuestContext::default();
        apply_windows(&c, &mut back);
        assert_eq!((back.gpr, back.rip, back.rflags, back.fxsave), (g.gpr, g.rip, g.rflags, g.fxsave));
    }

    #[test]
    fn integer_only_context_keeps_control_registers() {
        let mut c = to_windows(&GuestContext::default());
        c.ContextFlags = CONTEXT_INTEGER;
        c.Rbx = 7;
        c.Rip = 0x1234;
        let mut g = GuestContext { rip: 0x99, ..GuestContext::default() };
        g.gpr[GuestContext::RSP] = 0x500;
        apply_windows(&c, &mut g);
        assert_eq!((g.gpr[3], g.rip, g.gpr[GuestContext::RSP]), (7, 0x99, 0x500));
    }

    #[test]
    fn breakpoint_moves_back_to_the_int3() {
        let fault = GuestFault { kind: FaultKind::Breakpoint, pc: 0x1001, address: 0, access: Access::Read, compat: false };
        let mut g = GuestContext { rip: 0x1001, ..GuestContext::default() };
        let r = fault_record(&fault, &mut g).unwrap();
        assert_eq!((r.ExceptionCode, r.ExceptionAddress as u64, g.rip, r.NumberParameters), (STATUS_BREAKPOINT, 0x1000, 0x1000, 1));
    }

    #[test]
    fn access_violation_reports_access_and_address() {
        let fault = GuestFault { kind: FaultKind::AccessViolation, pc: 0x10, address: 0x20, access: Access::Write, compat: false };
        let r = fault_record(&fault, &mut GuestContext::default()).unwrap();
        assert_eq!((r.NumberParameters, r.ExceptionInformation[0], r.ExceptionInformation[1]), (2, 1, 0x20));
    }

    #[test]
    fn delivery_lays_out_record_and_context_on_the_stack() {
        let mut stack = alloc::vec![0u8; 0x2000];
        let top = (stack.as_mut_ptr() as u64 + 0x2000) & !15;
        let mut regs = GuestContext::default();
        regs.gpr[GuestContext::RSP] = top;
        let record = fault_record(&GuestFault { kind: FaultKind::IllegalInstruction, pc: 5, address: 0, access: Access::Read, compat: false }, &mut regs).unwrap();
        let bounds = Stack { limit: stack.as_ptr() as u64, base: top };
        regs.rflags = 0x646;
        let p: &MockPlatform = alloc::boxed::Box::leak(alloc::boxed::Box::default());
        deliver(p, &record, &mut regs, 0x7777, bounds, false).unwrap();
        let rsp = regs.gpr[GuestContext::RSP];
        assert_eq!((regs.rip, rsp % 16, regs.rflags), (0x7777, 8, 0x246));
        assert!(regs.gpr[GuestContext::RCX] >= rsp + 0x28 && regs.gpr[GuestContext::RDX] % 16 == 0);
        // SAFETY: written by deliver.
        assert_eq!(unsafe { (*(regs.gpr[GuestContext::RCX] as *const EXCEPTION_RECORD)).ExceptionCode }, STATUS_ILLEGAL_INSTRUCTION);
        // Not enough room: fails without touching the registers.
        let mut small = GuestContext::default();
        small.gpr[GuestContext::RSP] = top;
        assert!(deliver(p, &record, &mut small, 1, Stack { limit: top - 0x100, base: top }, false).is_err());
        assert_eq!(small.rip, 0);
        // A stack pointer above the stack base: refused.
        small.gpr[GuestContext::RSP] = top + 16;
        assert!(deliver(p, &record, &mut small, 1, bounds, false).is_err());
        assert_eq!(small.rip, 0);
    }

    #[test]
    fn compat_frame_passes_stdcall_arguments_aligned() {
        let stack = Stack { limit: 0x1_0000, base: 0x2_0000 };
        let (context_at, record_at, entry) = frame_layout(0x1_fffc, 0x2cc, 0x50, stack, true).unwrap();
        assert_eq!((context_at % 16, record_at % 16, (entry + 4) % 16), (0, 0, 0));
        assert!(context_at + 0x2cc <= 0x1_fffc && record_at + 0x50 <= context_at && entry + 12 <= record_at);
        // Refused: at or below the limit, above the base, or no room.
        assert!(frame_layout(0x1_0000, 0x2cc, 0x50, stack, true).is_none());
        assert!(frame_layout(0x2_0004, 0x2cc, 0x50, stack, true).is_none());
        assert!(frame_layout(0x1_0100, 0x2cc, 0x50, stack, true).is_none());
    }
}
