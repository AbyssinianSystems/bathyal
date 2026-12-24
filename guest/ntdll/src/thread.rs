// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Threads in guest ntdll: where new threads start and how they end, and a lock for
//! ntdll's own shared state.
//!
//! Original. A new thread runs each TLS callback and DLL entry point with
//! DLL_THREAD_ATTACH, as Windows documents for DllMain, then its start routine; it
//! ends through RtlExitUserThread, which runs them again with DLL_THREAD_DETACH.
//! Unlike Windows, no loader lock serializes these calls.

use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use windows_sys::Win32::System::SystemServices::{DLL_THREAD_ATTACH, DLL_THREAD_DETACH};

use crate::abi;

static START_BLOCK: AtomicPtr<abi::StartBlock> = AtomicPtr::new(core::ptr::null_mut());

pub fn set_start_block(block: *const abi::StartBlock) {
    START_BLOCK.store(block.cast_mut(), Ordering::Release);
}

type InitFn = unsafe extern "system" fn(module: usize, reason: u32, reserved: usize) -> i32;
type StartFn = unsafe extern "system" fn(argument: usize) -> u32;
type WaitFn = unsafe extern "system" fn(address: *const u32, expected: u32, timeout: *const i64) -> i32;
type WakeFn = unsafe extern "system" fn(address: *const u32, count: u32) -> i32;
type TerminateFn = unsafe extern "system" fn(thread: isize, status: u32) -> i32;

/// Call every TLS callback and DLL entry point with `reason`, in initialization order.
fn notify(reason: u32) {
    let block = START_BLOCK.load(Ordering::Acquire);
    if block.is_null() {
        return;
    }
    // SAFETY: the host built the block; routines are code in loaded images.
    unsafe {
        let block = &*block;
        for r in &block.routines[..block.count as usize] {
            let f: InitFn = core::mem::transmute(r.routine as usize);
            f(r.module as usize, reason, 0);
        }
    }
}

/// Bathyal-private thread start, where the host enters every thread but the first
/// (the role RtlUserThreadStart plays on Windows).
///
/// # Safety
/// `start` must be a thread start routine.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BathyalThreadStart(start: usize, argument: usize) -> ! {
    crate::set_initial_fpu_control();
    // A 32-bit thread's TEB gets the 32-bit PEB, which only guest ntdll knows.
    #[cfg(target_arch = "x86")]
    // SAFETY: this thread's TEB is mapped and its own.
    unsafe {
        (*(crate::rt::teb() as *mut windows_sys::Win32::System::Threading::TEB)).ProcessEnvironmentBlock = crate::process32::peb();
    }
    notify(DLL_THREAD_ATTACH);
    // SAFETY: the creator passed a start routine.
    let code = unsafe { core::mem::transmute::<usize, StartFn>(start)(argument) };
    RtlExitUserThread(code)
}

/// End the calling thread with `status`. The last thread to end ends the process.
#[unsafe(no_mangle)]
pub extern "system" fn RtlExitUserThread(status: u32) -> ! {
    crate::fls::BathyalFlsExit();
    notify(DLL_THREAD_DETACH);
    // SAFETY: NtTerminateThread is a stub with this signature; on the current thread
    // it does not return.
    unsafe {
        let f: TerminateFn = core::mem::transmute(crate::NtTerminateThread as *const () as usize);
        f(-2, status);
        core::arch::asm!("ud2", options(noreturn))
    }
}

/// Block while `*word == expected`. May return early.
pub fn wait(word: &AtomicU32, expected: u32) {
    // SAFETY: BathyalWaitOnAddress is a stub with this signature.
    unsafe {
        let f: WaitFn = core::mem::transmute(crate::BathyalWaitOnAddress as *const () as usize);
        f(word.as_ptr(), expected, core::ptr::null());
    }
}

/// Wake up to `count` threads blocked on `word`.
pub fn wake(word: &AtomicU32, count: u32) {
    // SAFETY: BathyalWakeAddress is a stub with this signature.
    unsafe {
        let f: WakeFn = core::mem::transmute(crate::BathyalWakeAddress as *const () as usize);
        f(word.as_ptr(), count);
    }
}

/// A lock for ntdll's process-wide state. Not reentrant.
pub struct Lock(AtomicU32);

impl Lock {
    pub const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// Run `f` holding the lock.
    pub fn with<R>(&self, f: impl FnOnce() -> R) -> R {
        // 0 unlocked, 1 locked, 2 locked and contended.
        if self.0.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
            while self.0.swap(2, Ordering::Acquire) != 0 {
                wait(&self.0, 2);
            }
        }
        let r = f();
        if self.0.swap(0, Ordering::Release) == 2 {
            wake(&self.0, 1);
        }
        r
    }
}

/// This thread's Bathyal-private TEB data (see `abi::TEB_BATHYAL_PRIVATE`).
#[cfg_attr(target_arch = "x86", allow(dead_code))]
pub fn private() -> *mut u64 {
    // On x86 this is the 32-bit TEB; the private area belongs to the 64-bit one.
    #[cfg(target_arch = "x86")]
    let teb = crate::rt::teb() - abi::TEB32_OFFSET;
    #[cfg(target_arch = "x86_64")]
    let teb = crate::rt::teb();
    (teb + abi::TEB_BATHYAL_PRIVATE) as *mut u64
}
