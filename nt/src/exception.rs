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

use platform::{Access, FaultKind, GuestContext, GuestFault};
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

/// Write `record` and `context` below the guest's stack pointer and point the
/// guest at `dispatcher(record, context)`, entered as if called. Fails if the
/// stack has no room above `stack_limit`.
///
/// # Safety
/// The guest stack between `stack_limit` and the current stack pointer must be
/// writable memory the guest owns.
pub unsafe fn deliver(record: &EXCEPTION_RECORD, context: &CONTEXT, regs: &mut GuestContext, dispatcher: u64, stack_limit: u64) -> Result<(), ()> {
    let rsp = regs.gpr[GuestContext::RSP];
    let context_at = rsp.checked_sub(size_of::<CONTEXT>() as u64).ok_or(())? & !15;
    let record_at = context_at.checked_sub(size_of::<EXCEPTION_RECORD>() as u64).ok_or(())? & !15;
    // A zero return address, then the 32-byte shadow space a callee may use.
    let entry_rsp = record_at.checked_sub(0x28).ok_or(())?;
    if entry_rsp < stack_limit {
        return Err(());
    }
    // SAFETY: the caller vouches for the stack; the ranges were checked above.
    unsafe {
        ptr::write(context_at as *mut CONTEXT, *context);
        ptr::write(record_at as *mut EXCEPTION_RECORD, *record);
        ptr::write(entry_rsp as *mut u64, 0);
    }
    regs.gpr[GuestContext::RSP] = entry_rsp;
    regs.gpr[GuestContext::RCX] = record_at;
    regs.gpr[GuestContext::RDX] = context_at;
    regs.rip = dispatcher;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let fault = GuestFault { kind: FaultKind::Breakpoint, pc: 0x1001, address: 0, access: Access::Read };
        let mut g = GuestContext { rip: 0x1001, ..GuestContext::default() };
        let r = fault_record(&fault, &mut g).unwrap();
        assert_eq!((r.ExceptionCode, r.ExceptionAddress as u64, g.rip, r.NumberParameters), (STATUS_BREAKPOINT, 0x1000, 0x1000, 1));
    }

    #[test]
    fn access_violation_reports_access_and_address() {
        let fault = GuestFault { kind: FaultKind::AccessViolation, pc: 0x10, address: 0x20, access: Access::Write };
        let r = fault_record(&fault, &mut GuestContext::default()).unwrap();
        assert_eq!((r.NumberParameters, r.ExceptionInformation[0], r.ExceptionInformation[1]), (2, 1, 0x20));
    }

    #[test]
    fn delivery_lays_out_record_and_context_on_the_stack() {
        let mut stack = alloc::vec![0u8; 0x2000];
        let top = (stack.as_mut_ptr() as u64 + 0x2000) & !15;
        let mut regs = GuestContext::default();
        regs.gpr[GuestContext::RSP] = top;
        let record = fault_record(&GuestFault { kind: FaultKind::IllegalInstruction, pc: 5, address: 0, access: Access::Read }, &mut regs).unwrap();
        let context = to_windows(&regs);
        // SAFETY: the vector is the "stack".
        unsafe { deliver(&record, &context, &mut regs, 0x7777, stack.as_ptr() as u64).unwrap() };
        let rsp = regs.gpr[GuestContext::RSP];
        assert_eq!((regs.rip, rsp % 16), (0x7777, 8));
        assert!(regs.gpr[GuestContext::RCX] >= rsp + 0x28 && regs.gpr[GuestContext::RDX] % 16 == 0);
        // SAFETY: written by deliver.
        assert_eq!(unsafe { (*(regs.gpr[GuestContext::RCX] as *const EXCEPTION_RECORD)).ExceptionCode }, STATUS_ILLEGAL_INSTRUCTION);
        // Not enough room: fails without touching the registers.
        let mut small = GuestContext::default();
        small.gpr[GuestContext::RSP] = top;
        assert!(unsafe { deliver(&record, &context, &mut small, 1, top - 0x100) }.is_err());
        assert_eq!(small.rip, 0);
    }
}
