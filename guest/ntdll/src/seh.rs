// SPDX-License-Identifier: GPL-3.0-or-later
//! Structured exception dispatch and unwinding.
//!
//! Written from Microsoft's documentation of x64 exception handling: the unwind
//! data format (UNWIND_INFO and its unwind codes), the language handler and
//! DISPATCHER_CONTEXT contract, and RtlUnwindEx. Order of dispatch, as on Windows:
//! vectored handlers, then frame-based handlers from the faulting frame outward,
//! then the top-level filter that kernel32's SetUnhandledExceptionFilter sets.
//!
//! Limits, each worth a test before it matters:
//! - Unwinding starts from the context of the exception being dispatched, so
//!   RtlUnwindEx works only from inside a handler (as __C_specific_handler calls
//!   it). Called at any other time, it reports STATUS_NOT_IMPLEMENTED and ends the
//!   process.
//! - Epilogs are not recognized: a frame stopped inside an epilog unwinds wrongly.
//!   Faults and calls do not normally happen there.
//! - Nested exceptions (an exception inside a handler) and collided unwinds are not
//!   handled specially.

use core::arch::naked_asm;
use core::ffi::c_void;
use core::mem::{offset_of, size_of, zeroed};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::thread::{self, Lock};

use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_INVALID_DISPOSITION, STATUS_INVALID_UNWIND_TARGET, STATUS_NONCONTINUABLE_EXCEPTION, STATUS_UNWIND,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, DISPATCHER_CONTEXT, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_POINTERS, EXCEPTION_RECORD,
    IMAGE_RUNTIME_FUNCTION_ENTRY, LPTOP_LEVEL_EXCEPTION_FILTER, PVECTORED_EXCEPTION_HANDLER, UNW_FLAG_CHAININFO,
    UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER,
};
use windows_sys::Win32::System::Kernel::{EXCEPTION_ROUTINE, ExceptionContinueExecution, ExceptionContinueSearch};
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, MEM_IMAGE};
use windows_sys::Win32::System::Kernel::EXCEPTION_DISPOSITION;
use windows_sys::Win32::System::SystemServices::{
    EXCEPTION_EXIT_UNWIND, EXCEPTION_NONCONTINUABLE, EXCEPTION_TARGET_UNWIND, EXCEPTION_UNWINDING, SCOPE_TABLE_AMD64,
    SCOPE_TABLE_AMD64_0,
};

use crate::{terminate, BathyalNotImplemented, NtContinue, NtQueryVirtualMemory, NtRaiseException};

type ContinueFn = unsafe extern "system" fn(context: *const CONTEXT, alert: u8) -> NTSTATUS;
type RaiseFn = unsafe extern "system" fn(record: *const EXCEPTION_RECORD, context: *const CONTEXT, first: u8) -> NTSTATUS;
type QueryFn = unsafe extern "system" fn(isize, u64, u32, *mut MEMORY_BASIC_INFORMATION, usize, *mut usize) -> NTSTATUS;

/// Resume the thread with `context`.
fn nt_continue(context: *const CONTEXT) -> ! {
    // SAFETY: NtContinue is a stub with this signature; it does not return on success.
    unsafe {
        let f: ContinueFn = core::mem::transmute(NtContinue as usize);
        let status = f(context, 0);
        terminate(status)
    }
}

/// End the process for an exception nothing handled: the host logs it and exits
/// with its code.
fn raise_unhandled(record: *const EXCEPTION_RECORD, context: *const CONTEXT) -> ! {
    // SAFETY: NtRaiseException is a stub with this signature.
    unsafe {
        let f: RaiseFn = core::mem::transmute(NtRaiseException as usize);
        let status = f(record, context, 0);
        terminate(status)
    }
}

fn not_implemented(name: &str) -> ! {
    type NotImplementedFn = unsafe extern "system" fn(name: *const u8, len: usize) -> NTSTATUS;
    // SAFETY: BathyalNotImplemented is a stub with this signature.
    let status = unsafe {
        let f: NotImplementedFn = core::mem::transmute(BathyalNotImplemented as usize);
        f(name.as_ptr(), name.len())
    };
    terminate(status)
}

// ---------------------------------------------------------------------------------
// Vectored handlers and the top-level filter.

const MAX_VECTORED: usize = 64;

struct Vectored {
    handlers: [PVECTORED_EXCEPTION_HANDLER; MAX_VECTORED],
    /// Indices into `handlers`, in calling order.
    order: [usize; MAX_VECTORED],
    count: usize,
}

/// Guarded by VECTORED_LOCK.
static mut VECTORED: Vectored = Vectored { handlers: [None; MAX_VECTORED], order: [0; MAX_VECTORED], count: 0 };
static VECTORED_LOCK: Lock = Lock::new();
/// The top-level filter's address, or 0.
static TOP_LEVEL_FILTER: AtomicUsize = AtomicUsize::new(0);

/// The context of the exception this thread is dispatching, where RtlUnwindEx
/// starts, kept in the thread's private TEB data.
fn dispatching() -> *const CONTEXT {
    // SAFETY: the private area lies inside this thread's TEB allocation.
    unsafe { *thread::private() as *const CONTEXT }
}

fn set_dispatching(context: *const CONTEXT) -> *const CONTEXT {
    // SAFETY: as above.
    unsafe { core::mem::replace(&mut *thread::private(), context as u64) as *const CONTEXT }
}

/// Add a vectored handler, first in line if `first` is nonzero. Returns a handle for
/// RtlRemoveVectoredExceptionHandler, or null if the table is full.
#[unsafe(no_mangle)]
pub extern "system" fn RtlAddVectoredExceptionHandler(first: u32, handler: PVECTORED_EXCEPTION_HANDLER) -> *mut c_void {
    // SAFETY: VECTORED is only touched under its lock.
    VECTORED_LOCK.with(|| unsafe {
        let v = &mut *ptr::addr_of_mut!(VECTORED);
        let Some(slot) = v.handlers.iter().position(|h| h.is_none()) else { return ptr::null_mut() };
        if handler.is_none() {
            return ptr::null_mut();
        }
        v.handlers[slot] = handler;
        if first != 0 {
            v.order.copy_within(0..v.count, 1);
            v.order[0] = slot;
        } else {
            v.order[v.count] = slot;
        }
        v.count += 1;
        ptr::addr_of_mut!(v.handlers[slot]).cast()
    })
}

/// Remove a vectored handler. Returns nonzero if `handle` was registered.
#[unsafe(no_mangle)]
pub extern "system" fn RtlRemoveVectoredExceptionHandler(handle: *mut c_void) -> u32 {
    // SAFETY: VECTORED is only touched under its lock.
    VECTORED_LOCK.with(|| unsafe {
        let v = &mut *ptr::addr_of_mut!(VECTORED);
        let Some(pos) = (0..v.count).find(|&i| ptr::addr_of_mut!(v.handlers[v.order[i]]).cast() == handle) else { return 0 };
        v.handlers[v.order[pos]] = None;
        v.order.copy_within(pos + 1..v.count, pos);
        v.count -= 1;
        1
    })
}

/// Bathyal-private: set the filter called for exceptions no handler took, returning
/// the previous one. kernel32's SetUnhandledExceptionFilter calls it.
#[unsafe(no_mangle)]
pub extern "system" fn BathyalSetUnhandledExceptionFilter(filter: LPTOP_LEVEL_EXCEPTION_FILTER) -> LPTOP_LEVEL_EXCEPTION_FILTER {
    let previous = TOP_LEVEL_FILTER.swap(filter.map_or(0, |f| f as usize), Ordering::AcqRel);
    // SAFETY: only filters (or 0, None) are stored.
    unsafe { core::mem::transmute::<usize, LPTOP_LEVEL_EXCEPTION_FILTER>(previous) }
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
    // Stack on entry: E, with the return address at [E]. Push the record, then room
    // for a 16-byte aligned CONTEXT above 32 bytes of shadow space. The context is
    // then made the caller's: rip the return address, rsp E + 8.
    naked_asm!(
        "push rcx",
        "sub rsp, {frame}",
        "lea rcx, [rsp + 0x20]",
        "call {capture}",
        "lea rax, [rsp + {frame} + 0x10]",
        "mov [rsp + 0x20 + {rsp}], rax",
        "mov rax, [rsp + {frame} + 8]",
        "mov [rsp + 0x20 + {rip}], rax",
        "mov rcx, [rsp + {frame}]",
        "lea rdx, [rsp + 0x20]",
        "call {raise}",
        "ud2",
        frame = const 0x20 + size_of::<CONTEXT>() + 0x10,
        capture = sym RtlCaptureContext,
        rsp = const offset_of!(CONTEXT, Rsp),
        rip = const offset_of!(CONTEXT, Rip),
        raise = sym raise,
    )
}

unsafe extern "system" fn raise(record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> ! {
    // SAFETY: built by RtlRaiseException from the caller's record.
    unsafe {
        (*record).ExceptionAddress = (*context).Rip as *mut c_void;
        if dispatch(record, context) {
            nt_continue(context)
        }
        unhandled(record, context)
    }
}

/// Fill `context` with the caller's registers, as they are at the return address.
///
/// # Safety
/// `context` must be a writable, 16-byte aligned CONTEXT.
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "system" fn RtlCaptureContext(context: *mut CONTEXT) {
    naked_asm!(
        "mov [rcx + {rax}], rax",
        "mov [rcx + {rax} + 8], rcx",
        "mov [rcx + {rax} + 16], rdx",
        "mov [rcx + {rax} + 24], rbx",
        "mov [rcx + {rax} + 40], rbp",
        "mov [rcx + {rax} + 48], rsi",
        "mov [rcx + {rax} + 56], rdi",
        "mov [rcx + {rax} + 64], r8",
        "mov [rcx + {rax} + 72], r9",
        "mov [rcx + {rax} + 80], r10",
        "mov [rcx + {rax} + 88], r11",
        "mov [rcx + {rax} + 96], r12",
        "mov [rcx + {rax} + 104], r13",
        "mov [rcx + {rax} + 112], r14",
        "mov [rcx + {rax} + 120], r15",
        "lea rax, [rsp + 8]",
        "mov [rcx + {rsp}], rax",
        "mov rax, [rsp]",
        "mov [rcx + {rip}], rax",
        "pushfq",
        "pop rax",
        "mov [rcx + {eflags}], eax",
        "mov [rcx + {segcs}], cs",
        "mov [rcx + {segds}], ds",
        "mov [rcx + {seges}], es",
        "mov [rcx + {segfs}], fs",
        "mov [rcx + {seggs}], gs",
        "mov [rcx + {segss}], ss",
        "fxsave [rcx + {fltsave}]",
        "stmxcsr [rcx + {mxcsr}]",
        // CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT
        "mov dword ptr [rcx + {flags}], 0x10000f",
        "mov rax, [rcx + {rax}]",
        "ret",
        rax = const offset_of!(CONTEXT, Rax),
        rsp = const offset_of!(CONTEXT, Rsp),
        rip = const offset_of!(CONTEXT, Rip),
        eflags = const offset_of!(CONTEXT, EFlags),
        segcs = const offset_of!(CONTEXT, SegCs),
        segds = const offset_of!(CONTEXT, SegDs),
        seges = const offset_of!(CONTEXT, SegEs),
        segfs = const offset_of!(CONTEXT, SegFs),
        seggs = const offset_of!(CONTEXT, SegGs),
        segss = const offset_of!(CONTEXT, SegSs),
        fltsave = const offset_of!(CONTEXT, Anonymous),
        mxcsr = const offset_of!(CONTEXT, MxCsr),
        flags = const offset_of!(CONTEXT, ContextFlags),
    )
}

// ---------------------------------------------------------------------------------
// Dispatch.

/// Offer the exception to every handler. True if one continued execution, with
/// `context` holding where to resume.
unsafe fn dispatch(record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> bool {
    // SAFETY: valid record and context from the callers.
    unsafe {
        let mut pointers = EXCEPTION_POINTERS { ExceptionRecord: record, ContextRecord: context };
        // Handlers run without the lock, and may add or remove handlers: take a copy.
        // A handler removed meanwhile by another thread may still be called once.
        let (handlers, order, count) = VECTORED_LOCK.with(|| {
            let v = &*ptr::addr_of!(VECTORED);
            (v.handlers, v.order, v.count)
        });
        for &slot in &order[..count] {
            if let Some(h) = handlers[slot] {
                if h(&mut pointers) == EXCEPTION_CONTINUE_EXECUTION {
                    return true;
                }
            }
        }
        let previous = set_dispatching(context);
        let handled = dispatch_frames(record, context);
        set_dispatching(previous);
        handled
    }
}

/// Call each frame's exception handler, from the faulting frame outward.
unsafe fn dispatch_frames(record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> bool {
    // SAFETY: as in dispatch.
    unsafe {
        let mut walk = *context;
        loop {
            let pc = walk.Rip;
            if !on_stack(walk.Rsp) || pc == 0 {
                return false;
            }
            let Some((image, entry)) = lookup(pc) else { return false };
            let Some(entry) = entry else {
                leaf_unwind(&mut walk);
                continue;
            };
            let (mut data, mut frame) = (ptr::null_mut(), 0);
            let Ok(handler) = virtual_unwind(UNW_FLAG_EHANDLER, image, pc, entry, &mut walk, &mut data, &mut frame) else {
                return false;
            };
            let Some(h) = handler else { continue };
            let dc = DISPATCHER_CONTEXT {
                ControlPc: pc,
                ImageBase: image,
                FunctionEntry: entry,
                EstablisherFrame: frame,
                TargetIp: 0,
                ContextRecord: context,
                LanguageHandler: handler,
                HandlerData: data,
                HistoryTable: ptr::null_mut(),
                ScopeIndex: 0,
                Fill0: 0,
            };
            let disposition = h(record, frame as *const c_void, context, ptr::addr_of!(dc).cast());
            if disposition == ExceptionContinueExecution {
                if (*record).ExceptionFlags & EXCEPTION_NONCONTINUABLE != 0 {
                    raise_nested(STATUS_NONCONTINUABLE_EXCEPTION, record, context);
                }
                return true;
            }
            if disposition != ExceptionContinueSearch {
                raise_nested(STATUS_INVALID_DISPOSITION, record, context);
            }
        }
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
    nested.ExceptionAddress = unsafe { (*context).Rip } as *mut c_void;
    raise_unhandled(&nested, context)
}

/// No handler took the exception: ask the top-level filter, then end the process.
unsafe fn unhandled(record: *mut EXCEPTION_RECORD, context: *mut CONTEXT) -> ! {
    // SAFETY: valid record and context; only filters are stored.
    unsafe {
        let filter = core::mem::transmute::<usize, LPTOP_LEVEL_EXCEPTION_FILTER>(TOP_LEVEL_FILTER.load(Ordering::Acquire));
        if let Some(filter) = filter {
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

// ---------------------------------------------------------------------------------
// Function tables and virtual unwinding.

/// The thread's stack bounds from the TIB: limit, base.
fn stack_bounds() -> (u64, u64) {
    let (base, limit): (u64, u64);
    // SAFETY: gs points at the TEB; NT_TIB.StackBase is at 8, StackLimit at 0x10.
    unsafe {
        core::arch::asm!("mov {}, gs:[8]", out(reg) base, options(nostack, readonly, preserves_flags));
        core::arch::asm!("mov {}, gs:[0x10]", out(reg) limit, options(nostack, readonly, preserves_flags));
    }
    (limit, base)
}

fn on_stack(rsp: u64) -> bool {
    let (limit, base) = stack_bounds();
    // The guard page below the limit is still the stack's.
    rsp >= limit.saturating_sub(0x1000) && rsp < base
}

/// The image holding `pc`, and its function table entry if `pc` is in a function
/// that has one (otherwise it is a leaf). None if `pc` is not in an image.
unsafe fn lookup(pc: u64) -> Option<(u64, Option<*mut IMAGE_RUNTIME_FUNCTION_ENTRY>)> {
    // SAFETY: NtQueryVirtualMemory is a stub with this signature; image headers
    // are mapped and were checked by the loader.
    unsafe {
        let query: QueryFn = core::mem::transmute(NtQueryVirtualMemory as usize);
        let mut info: MEMORY_BASIC_INFORMATION = zeroed();
        if query(-1, pc, 0, &mut info, size_of::<MEMORY_BASIC_INFORMATION>(), ptr::null_mut()) != 0 || info.Type != MEM_IMAGE {
            return None;
        }
        let image = info.AllocationBase as u64;
        // PE32+: e_lfanew at 0x3c; the data directories start 24 + 112 bytes into the
        // NT headers; the exception directory is entry 3.
        let nt = image + u64::from(ptr::read_unaligned((image + 0x3c) as *const u32));
        let dir = nt + 24 + 112 + 3 * 8;
        let (rva, size) = (ptr::read_unaligned(dir as *const u32), ptr::read_unaligned((dir + 4) as *const u32));
        let table = (image + u64::from(rva)) as *mut IMAGE_RUNTIME_FUNCTION_ENTRY;
        let count = size as usize / size_of::<IMAGE_RUNTIME_FUNCTION_ENTRY>();
        let target = (pc - image) as u32;
        let (mut lo, mut hi) = (0, count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let e = &*table.add(mid);
            if target < e.BeginAddress {
                hi = mid;
            } else if target >= e.EndAddress {
                lo = mid + 1;
            } else {
                return Some((image, Some(table.add(mid))));
            }
        }
        Some((image, None))
    }
}

/// Find the function table entry for `pc` and its image base.
///
/// # Safety
/// `image_base` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlLookupFunctionEntry(pc: u64, image_base: *mut u64, _history: *mut c_void) -> *mut IMAGE_RUNTIME_FUNCTION_ENTRY {
    // SAFETY: caller contract.
    unsafe {
        match lookup(pc) {
            Some((image, Some(entry))) => {
                *image_base = image;
                entry
            }
            _ => ptr::null_mut(),
        }
    }
}

/// A leaf function: no prolog, so the return address is at rsp.
unsafe fn leaf_unwind(c: &mut CONTEXT) {
    // SAFETY: rsp was checked to be on the stack.
    c.Rip = unsafe { ptr::read(c.Rsp as *const u64) };
    c.Rsp += 8;
}

fn reg(c: &mut CONTEXT, n: usize) -> &mut u64 {
    // SAFETY: CONTEXT holds Rax through R15 as 16 consecutive u64 fields, in the
    // register numbering unwind codes use.
    unsafe { &mut (*ptr::addr_of_mut!(c.Rax).cast::<[u64; 16]>())[n] }
}

fn xmm(c: &mut CONTEXT, n: usize) -> *mut u128 {
    // XMM registers start 160 bytes into the FXSAVE image.
    (ptr::addr_of_mut!(c.Anonymous) as usize + 160 + 16 * n) as *mut u128
}

// Unwind operation codes.
const UWOP_PUSH_NONVOL: u16 = 0;
const UWOP_ALLOC_LARGE: u16 = 1;
const UWOP_ALLOC_SMALL: u16 = 2;
const UWOP_SET_FPREG: u16 = 3;
const UWOP_SAVE_NONVOL: u16 = 4;
const UWOP_SAVE_NONVOL_FAR: u16 = 5;
const UWOP_EPILOG: u16 = 6;
const UWOP_SAVE_XMM128: u16 = 8;
const UWOP_SAVE_XMM128_FAR: u16 = 9;
const UWOP_PUSH_MACHFRAME: u16 = 10;

/// Unwind slots an operation uses after its own.
fn extra_slots(op: u16, info: u16) -> usize {
    match op {
        UWOP_ALLOC_LARGE if info == 0 => 1,
        UWOP_ALLOC_LARGE => 2,
        UWOP_SAVE_NONVOL | UWOP_SAVE_XMM128 | UWOP_EPILOG => 1,
        UWOP_SAVE_NONVOL_FAR | UWOP_SAVE_XMM128_FAR => 2,
        _ => 0,
    }
}

/// Unwind one frame: undo the prolog of the function `entry` describes, as far as
/// it ran at `pc`, then pop the return address. Updates `context` to the caller's
/// registers and returns the requested kind of handler, if the function has one and
/// `pc` is past its prolog. `Err` for unwind data Bathyal cannot read.
unsafe fn virtual_unwind(
    kind: u32,
    image: u64,
    pc: u64,
    mut entry: *mut IMAGE_RUNTIME_FUNCTION_ENTRY,
    context: &mut CONTEXT,
    handler_data: &mut *mut c_void,
    establisher: &mut u64,
) -> Result<EXCEPTION_ROUTINE, ()> {
    // SAFETY: entry and its unwind data lie in a mapped image; stack reads are within
    // the frames being unwound.
    unsafe {
        let offset = pc - image - u64::from((*entry).BeginAddress);
        let mut handler: EXCEPTION_ROUTINE = None;
        let mut machine_frame = false;
        let mut primary = true;
        loop {
            let info = (image + u64::from((*entry).Anonymous.UnwindInfoAddress)) as *const u8;
            let flags = u32::from(*info >> 3);
            let prolog = u64::from(*info.add(1));
            let count = usize::from(*info.add(2));
            let frame_reg = usize::from(*info.add(3) & 0xf);
            let frame_offset = u64::from(*info.add(3) >> 4) * 16;
            let codes = info.add(4) as *const u16;
            let slot = |i: usize| u64::from(ptr::read_unaligned(codes.add(i)));
            // Only the primary function's prolog can be partly run; chained entries
            // describe prologs that completed.
            let in_prolog = primary && offset < prolog;
            let ran = |i: usize| !in_prolog || (slot(i) & 0xff) <= offset;

            // The establisher frame: the frame register minus its offset once the prolog
            // has set it, otherwise rsp.
            let mut frame = context.Rsp;
            if frame_reg != 0 {
                let mut i = 0;
                while i < count {
                    let (op, opinfo) = ((slot(i) >> 8) as u16 & 0xf, (slot(i) >> 12) as u16);
                    if op == UWOP_SET_FPREG && ran(i) {
                        frame = *reg(context, frame_reg) - frame_offset;
                    }
                    i += 1 + extra_slots(op, opinfo);
                }
            }
            if primary {
                *establisher = frame;
            }

            let mut i = 0;
            while i < count {
                let (op, opinfo) = ((slot(i) >> 8) as u16 & 0xf, (slot(i) >> 12) as u16);
                let next = i + 1 + extra_slots(op, opinfo);
                if !ran(i) {
                    i = next;
                    continue;
                }
                let r = usize::from(opinfo);
                match op {
                    UWOP_PUSH_NONVOL => {
                        *reg(context, r) = ptr::read(context.Rsp as *const u64);
                        context.Rsp += 8;
                    }
                    UWOP_ALLOC_LARGE if opinfo == 0 => context.Rsp += slot(i + 1) * 8,
                    UWOP_ALLOC_LARGE => context.Rsp += slot(i + 1) | (slot(i + 2) << 16),
                    UWOP_ALLOC_SMALL => context.Rsp += u64::from(opinfo) * 8 + 8,
                    UWOP_SET_FPREG => context.Rsp = *reg(context, frame_reg) - frame_offset,
                    UWOP_SAVE_NONVOL => *reg(context, r) = ptr::read((frame + slot(i + 1) * 8) as *const u64),
                    UWOP_SAVE_NONVOL_FAR => *reg(context, r) = ptr::read((frame + (slot(i + 1) | (slot(i + 2) << 16))) as *const u64),
                    UWOP_SAVE_XMM128 => *xmm(context, r) = ptr::read_unaligned((frame + slot(i + 1) * 16) as *const u128),
                    UWOP_SAVE_XMM128_FAR => {
                        *xmm(context, r) = ptr::read_unaligned((frame + (slot(i + 1) | (slot(i + 2) << 16))) as *const u128)
                    }
                    UWOP_PUSH_MACHFRAME => {
                        // An interrupt frame: optional error code, then rip, cs, rflags,
                        // rsp, ss.
                        let base = context.Rsp + if opinfo == 1 { 8 } else { 0 };
                        context.Rip = ptr::read(base as *const u64);
                        context.EFlags = ptr::read((base + 16) as *const u64) as u32;
                        context.Rsp = ptr::read((base + 24) as *const u64);
                        machine_frame = true;
                    }
                    UWOP_EPILOG => {}
                    _ => return Err(()),
                }
                i = next;
            }

            // After the codes (padded to an even count): a handler or a chained entry.
            let after = codes.add((count + 1) & !1) as *const u32;
            if flags & UNW_FLAG_CHAININFO != 0 {
                entry = after as *mut IMAGE_RUNTIME_FUNCTION_ENTRY;
                primary = false;
                continue;
            }
            if primary && !in_prolog && flags & kind != 0 {
                handler = core::mem::transmute::<usize, EXCEPTION_ROUTINE>((image + u64::from(ptr::read_unaligned(after))) as usize);
                *handler_data = after.add(1) as *mut c_void;
            }
            break;
        }
        if !machine_frame {
            context.Rip = ptr::read(context.Rsp as *const u64);
            context.Rsp += 8;
        }
        Ok(handler)
    }
}

/// Unwind one frame of `context` (see virtual_unwind). Context pointers are not
/// supported and must be null.
///
/// # Safety
/// The arguments must describe a live frame of this thread.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlVirtualUnwind(
    kind: u32,
    image: u64,
    pc: u64,
    entry: *mut IMAGE_RUNTIME_FUNCTION_ENTRY,
    context: *mut CONTEXT,
    handler_data: *mut *mut c_void,
    establisher: *mut u64,
    context_pointers: *mut c_void,
) -> EXCEPTION_ROUTINE {
    if !context_pointers.is_null() {
        not_implemented("ntdll.RtlVirtualUnwind with context pointers");
    }
    // SAFETY: caller contract.
    unsafe { virtual_unwind(kind, image, pc, entry, &mut *context, &mut *handler_data, &mut *establisher).unwrap_or(None) }
}

/// Unwind to `target_frame`, calling each intermediate frame's termination
/// handler, then resume at `target_ip` in that frame with `return_value` in rax.
///
/// # Safety
/// Must be called from a handler during exception dispatch (see the module note).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlUnwindEx(
    target_frame: u64,
    target_ip: u64,
    record: *mut EXCEPTION_RECORD,
    return_value: u64,
    _context: *mut CONTEXT,
    _history: *mut c_void,
) -> ! {
    // SAFETY: the dispatch in progress owns its context; frames are live.
    unsafe {
        let start = dispatching();
        if start.is_null() || target_frame == 0 {
            not_implemented("ntdll.RtlUnwindEx outside exception dispatch");
        }
        let mut unwind_record: EXCEPTION_RECORD = if record.is_null() {
            let mut r: EXCEPTION_RECORD = zeroed();
            r.ExceptionCode = STATUS_UNWIND;
            r.ExceptionAddress = (*start).Rip as *mut c_void;
            r
        } else {
            *record
        };
        unwind_record.ExceptionFlags |= EXCEPTION_UNWINDING;

        let mut walk = *start;
        loop {
            let pc = walk.Rip;
            if !on_stack(walk.Rsp) || pc == 0 {
                raise_nested(STATUS_INVALID_UNWIND_TARGET, &mut unwind_record, &mut walk);
            }
            let Some((image, entry)) = lookup(pc) else {
                raise_nested(STATUS_INVALID_UNWIND_TARGET, &mut unwind_record, &mut walk)
            };
            let Some(entry) = entry else {
                leaf_unwind(&mut walk);
                continue;
            };
            let mut frame_context = walk;
            let (mut data, mut frame) = (ptr::null_mut(), 0);
            let Ok(handler) = virtual_unwind(UNW_FLAG_UHANDLER, image, pc, entry, &mut walk, &mut data, &mut frame) else {
                raise_nested(STATUS_INVALID_UNWIND_TARGET, &mut unwind_record, &mut frame_context)
            };
            if frame > target_frame {
                raise_nested(STATUS_INVALID_UNWIND_TARGET, &mut unwind_record, &mut frame_context);
            }
            if frame == target_frame {
                unwind_record.ExceptionFlags |= EXCEPTION_TARGET_UNWIND;
            }
            if let Some(h) = handler {
                let dc = DISPATCHER_CONTEXT {
                    ControlPc: pc,
                    ImageBase: image,
                    FunctionEntry: entry,
                    EstablisherFrame: frame,
                    TargetIp: target_ip,
                    ContextRecord: &mut frame_context,
                    LanguageHandler: handler,
                    HandlerData: data,
                    HistoryTable: ptr::null_mut(),
                    ScopeIndex: 0,
                    Fill0: 0,
                };
                let mut handler_context = frame_context;
                if h(&mut unwind_record, frame as *const c_void, &mut handler_context, ptr::addr_of!(dc).cast()) != ExceptionContinueSearch {
                    raise_nested(STATUS_INVALID_DISPOSITION, &mut unwind_record, &mut frame_context);
                }
            }
            if frame == target_frame {
                frame_context.Rip = target_ip;
                frame_context.Rax = return_value;
                nt_continue(&frame_context);
            }
        }
    }
}

// ---------------------------------------------------------------------------------
// The C language handler. kernel32 and msvcrt forward their exports to it.

/// The language handler for C structured exception handling, from Microsoft's
/// documentation of x64 exception handling. The function's handler data is a scope
/// table; each scope has a code range, a filter (or termination handler) and, for
/// `__except` scopes, the address to resume at.
///
/// Dispatch: for each `__except` scope around the pc, ask its filter. A negative
/// answer continues execution, zero keeps searching, a positive one unwinds to the
/// scope's target with the exception code in rax. Unwind: run each termination
/// (`__finally`) scope around the pc, stopping at the `__except` scope being unwound
/// to. The filter value 1 (EXCEPTION_EXECUTE_HANDLER) means no filter to call.
///
/// # Safety
/// Called by exception dispatch with the arguments it documents.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __C_specific_handler(
    record: *mut EXCEPTION_RECORD,
    frame: *mut c_void,
    context: *mut CONTEXT,
    dc: *mut DISPATCHER_CONTEXT,
) -> EXCEPTION_DISPOSITION {
    type Filter = unsafe extern "C" fn(*mut EXCEPTION_POINTERS, *mut c_void) -> i32;
    type Termination = unsafe extern "C" fn(abnormal: u8, frame: *mut c_void);
    // SAFETY: dispatch passes a valid record, context and dispatcher context whose
    // handler data is this function's scope table.
    unsafe {
        let dc = &mut *dc;
        let table = dc.HandlerData as *const SCOPE_TABLE_AMD64;
        let count = (*table).Count;
        let scopes = ptr::addr_of!((*table).ScopeRecord) as *const SCOPE_TABLE_AMD64_0;
        let base = dc.ImageBase;
        let pc = (dc.ControlPc - base) as u32;
        let unwinding = (*record).ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND) != 0;
        for i in dc.ScopeIndex..count {
            let s = &*scopes.add(i as usize);
            if pc < s.BeginAddress || pc >= s.EndAddress {
                continue;
            }
            if !unwinding {
                if s.JumpTarget == 0 {
                    continue;
                }
                let verdict = if s.HandlerAddress == 1 {
                    1
                } else {
                    let filter: Filter = core::mem::transmute((base + u64::from(s.HandlerAddress)) as usize);
                    let mut pointers = EXCEPTION_POINTERS { ExceptionRecord: record, ContextRecord: context };
                    filter(&mut pointers, frame)
                };
                if verdict < 0 {
                    return ExceptionContinueExecution;
                }
                if verdict > 0 {
                    let target = base + u64::from(s.JumpTarget);
                    let code = (*record).ExceptionCode as u32 as u64;
                    RtlUnwindEx(frame as u64, target, record, code, dc.ContextRecord, dc.HistoryTable.cast());
                }
            } else if s.JumpTarget != 0 {
                if (*record).ExceptionFlags & EXCEPTION_TARGET_UNWIND != 0 && dc.TargetIp == base + u64::from(s.JumpTarget) {
                    break;
                }
            } else {
                // A termination handler runs once: later calls start after it.
                dc.ScopeIndex = i + 1;
                let handler: Termination = core::mem::transmute((base + u64::from(s.HandlerAddress)) as usize);
                handler(1, frame);
            }
        }
        ExceptionContinueSearch
    }
}
