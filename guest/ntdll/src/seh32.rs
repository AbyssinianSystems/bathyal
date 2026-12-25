// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Structured exception dispatch for the 32-bit ntdll.
//!
//! Original, written from the documented x86 model: each thread keeps a chain of
//! EXCEPTION_REGISTRATION_RECORDs from fs:[0] (NT_TIB.ExceptionList), each naming
//! a handler with the EXCEPTION_ROUTINE signature, and RtlUnwind calls the handlers
//! of the frames above a target with EXCEPTION_UNWINDING set and unlinks them.
//! Order of dispatch, as on x64 (seh.rs): vectored handlers, the chain from fs:[0]
//! outward, then the top-level filter.
//!
//! The host delivers a hardware exception as an EXCEPTION_RECORD32 and a
//! WOW64_CONTEXT, which are this build's native EXCEPTION_RECORD and CONTEXT, and
//! takes the same layouts back through NtContinue and NtRaiseException
//! (nt/src/exception32.rs).
//!
//! Each registration record is checked before its handler runs: it must be 4-byte
//! aligned, inside the stack bounds in the TIB, and the chain at most MAX_FRAMES
//! long, so a corrupt or cyclic chain ends dispatch instead of hanging it. Limits,
//! each worth a test before it matters:
//! - SafeSEH handler tables and SEHOP chain validation are not checked.
//! - Nested exceptions (an exception inside a handler) and collided unwinds are not
//!   handled specially: Windows marks them through a frame of its own around each
//!   handler call; here dispatch starts again from fs:[0].

// windows-sys names the EXCEPTION_DISPOSITION values in camel case; they are matched on.
#![allow(non_upper_case_globals)]

use core::arch::{asm, naked_asm};
use core::ffi::c_void;
use core::mem::{offset_of, size_of, zeroed};

use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_BAD_STACK, STATUS_INVALID_DISPOSITION, STATUS_INVALID_UNWIND_TARGET, STATUS_NONCONTINUABLE_EXCEPTION,
    STATUS_UNWIND,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_X86, CONTEXT_INTEGER_X86, CONTEXT_SEGMENTS_X86, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_POINTERS,
    EXCEPTION_RECORD,
};
use windows_sys::Win32::System::Kernel::{
    EXCEPTION_DISPOSITION, EXCEPTION_REGISTRATION_RECORD, ExceptionCollidedUnwind, ExceptionContinueExecution,
    ExceptionContinueSearch, ExceptionNestedException,
};
use windows_sys::Win32::System::SystemServices::{EXCEPTION_EXIT_UNWIND, EXCEPTION_NONCONTINUABLE, EXCEPTION_UNWINDING};

use crate::{terminate, vectored, NtContinue, NtRaiseException};

/// `EXCEPTION_STACK_INVALID`: dispatch stopped at a registration record outside the
/// stack.
const EXCEPTION_STACK_INVALID: u32 = 0x8;
/// The Next of the last registration record.
const CHAIN_END: usize = usize::MAX;
/// Most registration records one dispatch or unwind walks.
const MAX_FRAMES: usize = 4096;
/// `ContextFlags` of a context captured in guest code: control, integer and
/// segment registers (CONTEXT_FULL). NtContinue leaves the FPU state alone.
const CAPTURED_CONTEXT_FLAGS: u32 = CONTEXT_CONTROL_X86 | CONTEXT_INTEGER_X86 | CONTEXT_SEGMENTS_X86;
/// Selectors reported in a captured context, as nt/src/exception32.rs reports them
/// for a fault.
const SEG_CS: u32 = 0x23;
const SEG_DATA: u32 = 0x2b;
const SEG_FS: u32 = 0x53;

type ContinueFn = unsafe extern "system" fn(context: *const CONTEXT, alert: u8) -> NTSTATUS;
type RaiseFn = unsafe extern "system" fn(record: *const EXCEPTION_RECORD, context: *const CONTEXT, first: u8) -> NTSTATUS;

/// Resume the thread with `context`.
fn nt_continue(context: *const CONTEXT) -> ! {
    // SAFETY: NtContinue is a stub with this signature; it does not return on success.
    unsafe {
        let f: ContinueFn = core::mem::transmute(NtContinue as *const () as usize);
        let status = f(context, 0);
        terminate(status)
    }
}

/// End the process for an exception nothing handled: the host logs it and exits
/// with its code.
fn raise_unhandled(record: *const EXCEPTION_RECORD, context: *const CONTEXT) -> ! {
    // SAFETY: NtRaiseException is a stub with this signature.
    unsafe {
        let f: RaiseFn = core::mem::transmute(NtRaiseException as *const () as usize);
        let status = f(record, context, 0);
        terminate(status)
    }
}

// ---------------------------------------------------------------------------------
// The registration chain.

/// The thread's first registration record (fs:[0]).
fn chain_head() -> usize {
    let head: usize;
    // SAFETY: fs points at the 32-bit TEB; NT_TIB.ExceptionList is at 0.
    unsafe { asm!("mov {}, fs:[0]", out(reg) head, options(nostack, readonly, preserves_flags)) };
    head
}

fn set_chain_head(head: usize) {
    // SAFETY: as in chain_head; the TIB is this thread's.
    unsafe { asm!("mov fs:[0], {}", in(reg) head, options(nostack, preserves_flags)) };
}

/// The thread's stack bounds from the TIB: limit, base.
fn stack_bounds() -> (usize, usize) {
    let (base, limit): (usize, usize);
    // SAFETY: NT_TIB.StackBase is at 4, StackLimit at 8.
    unsafe {
        asm!("mov {}, fs:[4]", out(reg) base, options(nostack, readonly, preserves_flags));
        asm!("mov {}, fs:[8]", out(reg) limit, options(nostack, readonly, preserves_flags));
    }
    (limit, base)
}

/// Whether a registration record at `frame` may be read and its handler called.
fn valid_frame(frame: usize, (limit, base): (usize, usize)) -> bool {
    frame.is_multiple_of(4)
        && frame >= limit
        && frame.checked_add(size_of::<EXCEPTION_REGISTRATION_RECORD>()).is_some_and(|end| end <= base)
        // SAFETY: inside the stack (checked above).
        && unsafe { (*(frame as *const EXCEPTION_REGISTRATION_RECORD)).Handler.is_some() }
}

/// Call an EXCEPTION_ROUTINE. Handlers are cdecl, but some pop their arguments: esp
/// is restored from ebp either way.
#[unsafe(naked)]
unsafe extern "C" fn call_handler(
    handler: usize,
    record: *mut EXCEPTION_RECORD,
    frame: usize,
    context: *mut CONTEXT,
    dispatcher_context: *mut c_void,
) -> EXCEPTION_DISPOSITION {
    naked_asm!(
        "push ebp",
        "mov ebp, esp",
        "push dword ptr [ebp + 24]",
        "push dword ptr [ebp + 20]",
        "push dword ptr [ebp + 16]",
        "push dword ptr [ebp + 12]",
        "call dword ptr [ebp + 8]",
        "mov esp, ebp",
        "pop ebp",
        "ret",
    )
}

/// Call the handler of the registration record at `frame`, checked by valid_frame.
unsafe fn call_frame(frame: usize, record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> EXCEPTION_DISPOSITION {
    // Handlers that look at the dispatcher context get a zeroed one.
    let mut dispatcher_context = [0usize; 2];
    // SAFETY: caller contract; the handler is non-null (valid_frame).
    unsafe {
        let handler = (*(frame as *const EXCEPTION_REGISTRATION_RECORD)).Handler.map_or(0, |h| h as usize);
        call_handler(handler, record, frame, context, dispatcher_context.as_mut_ptr().cast())
    }
}

// ---------------------------------------------------------------------------------
// Entry points: hardware exceptions from the host, software exceptions from
// RtlRaiseException.

/// Where the host resumes a thread that took a hardware exception, with the
/// record and context on the stack above. Bathyal-private (see nt/src/exception.rs).
///
/// # Safety
/// Entered by the host only.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BathyalExceptionDispatcher(record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> ! {
    // SAFETY: the host wrote both.
    unsafe {
        if dispatch(record, context) {
            nt_continue(context)
        }
        unhandled(record, context)
    }
}

/// Raise a software exception: dispatch `record` with the caller's context, and
/// return to the caller if a handler continues execution.
///
/// # Safety
/// `record` must be a valid, writable exception record.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "system" fn RtlRaiseException(record: *mut EXCEPTION_RECORD) {
    // Build a CONTEXT on a 16-byte aligned stack: the integer registers as they
    // are, ebp the caller's, eip the return address, and esp where the caller's
    // stack pointer is once this stdcall function has returned and popped its
    // argument.
    naked_asm!(
        "push ebp",
        "mov ebp, esp",
        "sub esp, {size}",
        "and esp, -16",
        "mov [esp + {eax}], eax",
        "mov [esp + {ecx}], ecx",
        "mov [esp + {edx}], edx",
        "mov [esp + {ebx}], ebx",
        "mov [esp + {esi}], esi",
        "mov [esp + {edi}], edi",
        "mov eax, [ebp]",
        "mov [esp + {ebp_}], eax",
        "mov eax, [ebp + 4]",
        "mov [esp + {eip}], eax",
        "lea eax, [ebp + 12]",
        "mov [esp + {esp_}], eax",
        "pushfd",
        "pop eax",
        "mov [esp + {eflags}], eax",
        "mov eax, esp",
        "push eax",
        "push dword ptr [ebp + 8]",
        "call {raise}",
        "ud2",
        size = const (size_of::<CONTEXT>() + 15) & !15,
        eax = const offset_of!(CONTEXT, Eax),
        ecx = const offset_of!(CONTEXT, Ecx),
        edx = const offset_of!(CONTEXT, Edx),
        ebx = const offset_of!(CONTEXT, Ebx),
        esi = const offset_of!(CONTEXT, Esi),
        edi = const offset_of!(CONTEXT, Edi),
        ebp_ = const offset_of!(CONTEXT, Ebp),
        eip = const offset_of!(CONTEXT, Eip),
        esp_ = const offset_of!(CONTEXT, Esp),
        eflags = const offset_of!(CONTEXT, EFlags),
        raise = sym raise,
    )
}

/// Fill `context` for the caller's caller, as Windows does: eip, esp and ebp are
/// where the function with the current ebp frame returns to, and the other registers
/// are as they are at the call. The selectors are the ones Windows reports, as for a
/// fault. The caller must have an ebp frame.
///
/// # Safety
/// `context` must be writable, and ebp must point at a frame.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "system" fn RtlCaptureContext(context: *mut CONTEXT) {
    naked_asm!(
        "push ebx",
        "pushfd",
        "mov ebx, [esp + 12]",
        "mov [ebx + {eax}], eax",
        "mov [ebx + {ecx}], ecx",
        "mov [ebx + {edx}], edx",
        "mov [ebx + {esi}], esi",
        "mov [ebx + {edi}], edi",
        "pop eax",
        "mov [ebx + {eflags}], eax",
        "mov eax, [esp]",
        "mov [ebx + {ebx_}], eax",
        "mov eax, [ebp]",
        "mov [ebx + {ebp_}], eax",
        "mov eax, [ebp + 4]",
        "mov [ebx + {eip}], eax",
        "lea eax, [ebp + 8]",
        "mov [ebx + {esp_}], eax",
        "mov dword ptr [ebx + {segcs}], {code}",
        "mov dword ptr [ebx + {segds}], {data}",
        "mov dword ptr [ebx + {seges}], {data}",
        "mov dword ptr [ebx + {segfs}], {teb}",
        "mov dword ptr [ebx + {seggs}], {data}",
        "mov dword ptr [ebx + {segss}], {data}",
        "mov dword ptr [ebx + {flags}], {captured}",
        "mov eax, [ebx + {eax}]",
        "pop ebx",
        "ret 4",
        eax = const offset_of!(CONTEXT, Eax),
        ecx = const offset_of!(CONTEXT, Ecx),
        edx = const offset_of!(CONTEXT, Edx),
        ebx_ = const offset_of!(CONTEXT, Ebx),
        esi = const offset_of!(CONTEXT, Esi),
        edi = const offset_of!(CONTEXT, Edi),
        ebp_ = const offset_of!(CONTEXT, Ebp),
        eip = const offset_of!(CONTEXT, Eip),
        esp_ = const offset_of!(CONTEXT, Esp),
        eflags = const offset_of!(CONTEXT, EFlags),
        segcs = const offset_of!(CONTEXT, SegCs),
        segds = const offset_of!(CONTEXT, SegDs),
        seges = const offset_of!(CONTEXT, SegEs),
        segfs = const offset_of!(CONTEXT, SegFs),
        seggs = const offset_of!(CONTEXT, SegGs),
        segss = const offset_of!(CONTEXT, SegSs),
        flags = const offset_of!(CONTEXT, ContextFlags),
        captured = const CAPTURED_CONTEXT_FLAGS,
        code = const SEG_CS,
        data = const SEG_DATA,
        teb = const SEG_FS,
    )
}

/// Fill the parts of a captured context the capture itself leaves out.
fn finish_capture(context: &mut CONTEXT) {
    context.ContextFlags = CAPTURED_CONTEXT_FLAGS;
    (context.SegCs, context.SegDs, context.SegEs, context.SegFs, context.SegGs, context.SegSs) =
        (SEG_CS, SEG_DATA, SEG_DATA, SEG_FS, SEG_DATA, SEG_DATA);
}

unsafe extern "system" fn raise(record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> ! {
    // SAFETY: built by RtlRaiseException from the caller's record. It wrote only the
    // registers, so the rest of the context is cleared here.
    unsafe {
        let c = &mut *context;
        c.Dr0 = 0;
        c.Dr1 = 0;
        c.Dr2 = 0;
        c.Dr3 = 0;
        c.Dr6 = 0;
        c.Dr7 = 0;
        c.FloatSave = zeroed();
        c.ExtendedRegisters = [0; 512];
        finish_capture(c);
        (*record).ExceptionAddress = c.Eip as *mut c_void;
        if dispatch(record, context) {
            nt_continue(context)
        }
        unhandled(record, context)
    }
}

// ---------------------------------------------------------------------------------
// Dispatch and unwinding.

/// Offer the exception to every handler. True if one continued execution, with
/// `context` holding where to resume.
unsafe fn dispatch(record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> bool {
    // SAFETY: valid record and context from the callers; frames are checked before
    // they are read.
    unsafe {
        let mut pointers = EXCEPTION_POINTERS { ExceptionRecord: record, ContextRecord: context };
        if vectored::call_handlers(&mut pointers) {
            return true;
        }
        let bounds = stack_bounds();
        let mut frame = chain_head();
        let mut steps = 0;
        while frame != CHAIN_END {
            if steps == MAX_FRAMES || !valid_frame(frame, bounds) {
                (*record).ExceptionFlags |= EXCEPTION_STACK_INVALID;
                return false;
            }
            steps += 1;
            match call_frame(frame, record, context) {
                ExceptionContinueExecution => {
                    if (*record).ExceptionFlags & EXCEPTION_NONCONTINUABLE != 0 {
                        raise_nested(STATUS_NONCONTINUABLE_EXCEPTION, record, context);
                    }
                    return true;
                }
                // A nested exception is reported by Windows' own frame around a
                // handler, which Bathyal does not install (see the module note).
                ExceptionContinueSearch | ExceptionNestedException => {}
                _ => raise_nested(STATUS_INVALID_DISPOSITION, record, context),
            }
            frame = (*(frame as *const EXCEPTION_REGISTRATION_RECORD)).Next as usize;
        }
        false
    }
}

/// An exception about the handling of `record` (for example a handler continuing a
/// noncontinuable exception). Treated as unhandled.
unsafe fn raise_nested(code: NTSTATUS, record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> ! {
    // SAFETY: plain data.
    let mut nested: EXCEPTION_RECORD = unsafe { zeroed() };
    nested.ExceptionCode = code;
    nested.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
    nested.ExceptionRecord = record;
    // SAFETY: valid context from the caller.
    nested.ExceptionAddress = unsafe { (*context).Eip } as *mut c_void;
    raise_unhandled(&nested, context)
}

/// No handler took the exception: ask the top-level filter, then end the process.
unsafe fn unhandled(record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> ! {
    // SAFETY: valid record and context.
    unsafe {
        if let Some(filter) = vectored::top_level_filter() {
            let pointers = EXCEPTION_POINTERS { ExceptionRecord: record, ContextRecord: context };
            match filter(&pointers) {
                EXCEPTION_CONTINUE_EXECUTION => nt_continue(context),
                // EXCEPTION_EXECUTE_HANDLER: the process ends with the exception code.
                1 => terminate((*record).ExceptionCode),
                // EXCEPTION_CONTINUE_SEARCH: default handling, which ends it too.
                _ => {}
            }
        }
        raise_unhandled(record, context)
    }
}

/// Unwind to the registration record `target`: call the handler of each record
/// above it with EXCEPTION_UNWINDING set (and EXCEPTION_EXIT_UNWIND if `target` is
/// null, which unwinds the whole chain), unlinking each after its handler returns.
/// Returns `return_value` to the caller, as Windows does in eax. `target_ip` is
/// not used: a frame handler that unwinds resumes its frame itself.
///
/// # Safety
/// `record`, if not null, must be a valid, writable exception record. The records
/// above `target` must still be on the stack, as they are while a handler runs.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlUnwind(target: *mut c_void, _target_ip: *mut c_void, record: *mut EXCEPTION_RECORD, return_value: usize) -> usize {
    // SAFETY: plain data.
    let (mut own_record, mut context): (EXCEPTION_RECORD, CONTEXT) = unsafe { (zeroed(), zeroed()) };
    finish_capture(&mut context);
    let record = if record.is_null() {
        own_record.ExceptionCode = STATUS_UNWIND;
        &mut own_record as *mut EXCEPTION_RECORD
    } else {
        record
    };
    let target = target as usize;
    // SAFETY: caller contract; frames are checked before they are read.
    unsafe {
        (*record).ExceptionFlags |= EXCEPTION_UNWINDING | if target == 0 { EXCEPTION_EXIT_UNWIND } else { 0 };
        let bounds = stack_bounds();
        let mut frame = chain_head();
        let mut steps = 0;
        while frame != CHAIN_END && frame != target {
            if target != 0 && frame > target {
                unwind_failed(STATUS_INVALID_UNWIND_TARGET, record, &mut context);
            }
            if steps == MAX_FRAMES || !valid_frame(frame, bounds) {
                unwind_failed(STATUS_BAD_STACK, record, &mut context);
            }
            steps += 1;
            match call_frame(frame, record, &mut context) {
                // A collided unwind is not detected (see the module note).
                ExceptionContinueSearch | ExceptionCollidedUnwind => {}
                _ => unwind_failed(STATUS_INVALID_DISPOSITION, record, &mut context),
            }
            frame = (*(frame as *const EXCEPTION_REGISTRATION_RECORD)).Next as usize;
            set_chain_head(frame);
        }
    }
    return_value
}

/// An unwind that cannot go on: treated as an unhandled, noncontinuable exception.
unsafe fn unwind_failed(code: NTSTATUS, record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> ! {
    // SAFETY: plain data; the caller's record and context.
    unsafe {
        let mut failed: EXCEPTION_RECORD = zeroed();
        failed.ExceptionCode = code;
        failed.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
        failed.ExceptionRecord = record;
        unhandled(&mut failed, context)
    }
}
