// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest threads: the memory each one gets (stack, TEB, implicit TLS) and the thread
//! object that handles refer to.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};

use platform::Platform;
use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_PENDING};
use windows_sys::Wdk::System::SystemServices::NT_TIB32;
use windows_sys::Win32::System::Kernel::NT_TIB;
use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::TEB;

use crate::abi;
use crate::loader::align_up;
use crate::vm::AddressSpace;

/// Process and thread ids. Windows ids are multiples of 4; the values are otherwise
/// arbitrary while Bathyal runs one process. Thread ids count up from the main
/// thread's.
pub const PROCESS_ID: u64 = 0x100;
pub const MAIN_THREAD_ID: u64 = 0x104;

/// Stack reservations are clamped to this range. All of a stack but its lowest page
/// is committed; stacks do not grow on demand yet.
pub const MIN_STACK: usize = 64 * 1024;
pub const MAX_STACK: usize = 256 * 1024 * 1024;

/// The executable's implicit TLS template, copied into each thread's block.
#[derive(Clone, Copy)]
pub struct TlsTemplate {
    pub start: usize,
    pub len: usize,
    pub zero_fill: usize,
}

pub struct Thread {
    pub id: u64,
    pub teb: u64,
    /// A 32-bit process's thread: its 32-bit TEB. 0 otherwise.
    pub teb32: u64,
    /// Lowest usable stack address: exceptions are delivered above it.
    pub stack_limit: u64,
    /// One past the highest stack address. Kept here, not read from the guest's TIB,
    /// so a guest cannot move the bounds exceptions are delivered within.
    pub stack_base: u64,
    /// Allocations released when the thread ends.
    memory: Vec<usize>,
    exit_status: AtomicU32,
    /// 0 while the thread runs, 1 once it has ended. Waiters block on it.
    pub ended: AtomicU32,
}

impl Thread {
    /// `STATUS_PENDING` (STILL_ACTIVE) while the thread runs.
    pub fn exit_status(&self) -> NTSTATUS {
        self.exit_status.load(Ordering::Acquire) as NTSTATUS
    }

    pub fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire) != 0
    }

    /// Record the exit status and release the thread's memory. The caller wakes waiters.
    pub fn end<P: Platform>(&self, platform: &P, vm: &mut AddressSpace, status: u32) {
        self.exit_status.store(status, Ordering::Release);
        self.ended.store(1, Ordering::Release);
        self.release(platform, vm);
    }

    /// Release the thread's stack, TEB and TLS, skipping any the guest already
    /// released (its address may hold a guest allocation by now).
    pub fn release<P: Platform>(&self, platform: &P, vm: &mut AddressSpace) {
        for &base in &self.memory {
            if let Err(status) = vm.release_owned(platform, base, self.id) {
                platform.log(format_args!("thread {:#x}: cannot release {base:#x}: {status:#x}", self.id));
            }
        }
    }
}

/// Allocate a thread's stack (`reserve` bytes, committed except its lowest page),
/// TEB and implicit TLS. Returns the thread and its initial stack pointer: 16-byte
/// aligned minus 8, below a zero return address and 32 bytes of shadow space.
///
/// A 32-bit process's thread (`wow64`) also gets a 32-bit TEB, `abi::TEB32_OFFSET`
/// after the 64-bit one, as on Windows; its stack pointer is 16-byte aligned minus 4
/// and leaves room for two stack arguments ([`set_wow64_arguments`]).
#[allow(clippy::too_many_arguments)]
pub fn create<P: Platform>(
    platform: &P,
    vm: &mut AddressSpace,
    peb: u64,
    tls: Option<TlsTemplate>,
    id: u64,
    reserve: usize,
    wow64: bool,
) -> Result<(Arc<Thread>, u64), NTSTATUS> {
    let page = platform.page_size();
    let mut memory = Vec::new();
    let result = build(platform, vm, peb, tls, id, reserve, wow64, page, &mut memory);
    match result {
        Ok((teb, stack_limit, stack_base, rsp)) => {
            let teb32 = if wow64 { teb + abi::TEB32_OFFSET as u64 } else { 0 };
            let thread = Thread { id, teb, teb32, stack_limit, stack_base, memory, exit_status: AtomicU32::new(STATUS_PENDING as u32), ended: AtomicU32::new(0) };
            Ok((Arc::new(thread), rsp))
        }
        Err(status) => {
            for base in memory {
                let _ = vm.release_owned(platform, base, id);
            }
            Err(status)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build<P: Platform>(
    platform: &P,
    vm: &mut AddressSpace,
    peb: u64,
    tls: Option<TlsTemplate>,
    id: u64,
    reserve: usize,
    wow64: bool,
    page: usize,
    memory: &mut Vec<usize>,
) -> Result<(u64, u64, u64, u64), NTSTATUS> {
    let stack_size = align_up(reserve.clamp(MIN_STACK, MAX_STACK), page);
    let (stack_bottom, _) = vm.allocate(platform, 0, stack_size + page, MEM_RESERVE, PAGE_READWRITE)?;
    vm.set_owner(stack_bottom, id);
    memory.push(stack_bottom);
    let stack_limit = stack_bottom + page;
    let stack_base = stack_limit + stack_size;
    vm.allocate(platform, stack_limit, stack_size, MEM_COMMIT, PAGE_READWRITE)?;

    let mut map = |vm: &mut AddressSpace, len: usize| -> Result<usize, NTSTATUS> {
        let (base, _) = vm.allocate(platform, 0, len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)?;
        vm.set_owner(base, id);
        memory.push(base);
        Ok(base)
    };


    let teb_size = if wow64 { abi::TEB_ALLOCATION_WOW64 } else { abi::TEB_ALLOCATION };
    let teb = map(vm, teb_size.max(size_of::<TEB>()))? as *mut TEB;
    // Implicit TLS: one slot, the executable's (index 0).
    let tls_pointer = map(vm, 8)? as *mut u64;
    let block = match tls {
        Some(t) => Some(map(vm, (t.len + t.zero_fill).max(1))?),
        None => None,
    };

    // SAFETY: fresh zeroed mappings sized for what is written; the TLS template lies
    // inside the mapped image (checked by the loader).
    unsafe {
        let tib = teb.cast::<NT_TIB>();
        (*tib).StackBase = stack_base as *mut _;
        (*tib).StackLimit = stack_limit as *mut _;
        (*tib).Self_ = tib;
        (*teb).ProcessEnvironmentBlock = peb as *mut _;
        (*teb).Reserved1[abi::TEB_CLIENT_ID_SLOT] = PROCESS_ID as *mut _;
        (*teb).Reserved1[abi::TEB_CLIENT_ID_SLOT + 1] = id as *mut _;
        (*teb).Reserved1[abi::TEB_TLS_POINTER_SLOT] = tls_pointer.cast();
        if let (Some(t), Some(block)) = (tls, block) {
            core::ptr::copy_nonoverlapping(t.start as *const u8, block as *mut u8, t.len);
            // A 32-bit thread's TLS array holds 32-bit pointers; all its memory lies
            // below 2 GB.
            if wow64 {
                *tls_pointer.cast::<u32>() = block as u32;
            } else {
                *tls_pointer = block as u64;
            }
        }
        if wow64 {
            // The 32-bit TEB's slots are 32-bit pointers at the same indexes (see
            // abi.rs on TEB slots). The guest ntdll fills in the PEB.
            let teb32 = teb.cast::<u8>().add(abi::TEB32_OFFSET);
            let tib = teb32.cast::<NT_TIB32>();
            // No SEH frame yet: the end of the chain is -1.
            (*tib).ExceptionList = u32::MAX;
            (*tib).StackBase = stack_base as u32;
            (*tib).StackLimit = stack_limit as u32;
            (*tib).Self_ = tib as u32;
            let slots = teb32.cast::<u32>();
            *slots.add(abi::TEB_CLIENT_ID_SLOT) = PROCESS_ID as u32;
            *slots.add(abi::TEB_CLIENT_ID_SLOT + 1) = id as u32;
            *slots.add(abi::TEB_TLS_POINTER_SLOT) = tls_pointer as u32;
        }
    }

    if wow64 {
        let esp = ((stack_base - 0x40) & !0xf) - 4;
        // SAFETY: inside the stack committed above.
        unsafe { *(esp as *mut u32) = 0 };
        return Ok((teb as u64, stack_limit as u64, stack_base as u64, esp as u64));
    }
    let rsp = ((stack_base - 0x40) & !0xf) - 8;
    // SAFETY: inside the stack committed above.
    unsafe { *(rsp as *mut u64) = 0 };
    Ok((teb as u64, stack_limit as u64, stack_base as u64, rsp as u64))
}

/// Put a 32-bit thread's two start arguments on its stack, above the zero return
/// address at `esp`, as a stdcall caller would.
///
/// # Safety
/// `esp` must be a stack pointer [`create`] returned for a WoW64 thread.
pub unsafe fn set_wow64_arguments(esp: u64, arg0: u64, arg1: u64) {
    // SAFETY: caller contract: create left 0x40 bytes above `esp`. 32-bit arguments.
    unsafe {
        *((esp + 4) as *mut u32) = arg0 as u32;
        *((esp + 8) as *mut u32) = arg1 as u32;
    }
}
