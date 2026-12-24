// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Bathyal's guest `kernel32.dll`. Milestone 1 exports: GetStdHandle, WriteConsoleW,
//! WriteFile, GetLastError, ExitProcess. Each is a thin layer over ntdll, as on Windows.

#![no_std]
#![allow(non_snake_case)]

use core::arch::asm;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FALSE, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS,
    TRUE, WAIT_EVENT, WAIT_FAILED,
};
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};
use windows_sys::Win32::System::Diagnostics::Debug::{
    RtlRaiseException, EXCEPTION_RECORD, LPTOP_LEVEL_EXCEPTION_FILTER, PVECTORED_EXCEPTION_HANDLER,
};
use windows_sys::Win32::System::SystemServices::{EXCEPTION_NONCONTINUABLE, EXCEPTION_SOFTWARE_ORIGINATE};
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, MEM_RELEASE};
use windows_sys::Win32::System::Threading::{
    CRITICAL_SECTION, SRWLOCK, EVENT_ALL_ACCESS, INFINITE, MUTEX_ALL_ACCESS, SEMAPHORE_ALL_ACCESS, LPTHREAD_START_ROUTINE, STACK_SIZE_PARAM_IS_A_RESERVATION, TEB, THREAD_CREATION_FLAGS, TLS_OUT_OF_INDEXES, FLS_OUT_OF_INDEXES, PFLS_CALLBACK_FUNCTION,
};

#[path = "../../rt.rs"]
mod rt;

#[path = "../../mem.rs"]
#[macro_use]
mod mem;
mem_private!();

mod console;
mod environment;
mod files;
mod heap;
mod locale;
mod paths;
mod slist;
mod startup;
mod stubs;
mod system;
mod text;
mod time;

#[path = "../../../nt/src/abi.rs"]
#[allow(dead_code)]
mod abi;

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtTerminateProcess(process: HANDLE, status: NTSTATUS) -> NTSTATUS;
    fn NtWriteFile(
        file: HANDLE,
        event: HANDLE,
        apc: *mut c_void,
        apc_context: *mut c_void,
        iosb: *mut IO_STATUS_BLOCK,
        buffer: *const c_void,
        length: u32,
        offset: *const i64,
        key: *const u32,
    ) -> NTSTATUS;
    fn NtDeviceIoControlFile(
        file: HANDLE,
        event: HANDLE,
        apc: *mut c_void,
        apc_context: *mut c_void,
        iosb: *mut IO_STATUS_BLOCK,
        code: u32,
        input: *const c_void,
        input_length: u32,
        output: *mut c_void,
        output_length: u32,
    ) -> NTSTATUS;
    fn NtAllocateVirtualMemory(process: HANDLE, base: *mut *mut c_void, zero_bits: usize, size: *mut usize, kind: u32, protect: u32) -> NTSTATUS;
    fn NtFreeVirtualMemory(process: HANDLE, base: *mut *mut c_void, size: *mut usize, kind: u32) -> NTSTATUS;
    fn NtProtectVirtualMemory(process: HANDLE, base: *mut *mut c_void, size: *mut usize, protect: u32, old: *mut u32) -> NTSTATUS;
    fn NtQueryVirtualMemory(process: HANDLE, base: *const c_void, class: u32, info: *mut c_void, length: usize, returned: *mut usize) -> NTSTATUS;
    fn RtlNtStatusToDosError(status: NTSTATUS) -> u32;
    fn RtlAddVectoredExceptionHandler(first: u32, handler: PVECTORED_EXCEPTION_HANDLER) -> *mut c_void;
    fn RtlRemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
    fn BathyalSetUnhandledExceptionFilter(filter: LPTOP_LEVEL_EXCEPTION_FILTER) -> LPTOP_LEVEL_EXCEPTION_FILTER;
    fn BathyalNotImplemented(name: *const u8, len: usize) -> NTSTATUS;
    fn BathyalCreateThread(
        start: usize,
        argument: *const c_void,
        flags: u32,
        commit: usize,
        reserve: usize,
        handle: *mut HANDLE,
        id: *mut u32,
    ) -> NTSTATUS;
    fn BathyalWaitOnAddress(address: *const u32, expected: u32, timeout: *const i64) -> NTSTATUS;
    fn BathyalWakeAddress(address: *const u32, count: u32) -> NTSTATUS;
    fn BathyalFlsAlloc(callback: PFLS_CALLBACK_FUNCTION) -> u32;
    fn BathyalFlsFree(index: u32) -> u32;
    fn BathyalFlsValue(index: u32) -> *mut *mut c_void;
    fn BathyalFlsExit();
    fn RtlExitUserThread(status: u32) -> !;
    fn NtWaitForSingleObject(handle: HANDLE, alertable: u8, timeout: *const i64) -> NTSTATUS;
    fn NtClose(handle: HANDLE) -> NTSTATUS;
    fn NtQueryInformationThread(thread: HANDLE, class: u32, info: *mut c_void, length: u32, returned: *mut u32) -> NTSTATUS;
    fn NtDelayExecution(alertable: u8, interval: *const i64) -> NTSTATUS;
    fn NtCreateEvent(handle: *mut HANDLE, access: u32, attributes: *const c_void, kind: u32, initial: u8) -> NTSTATUS;
    fn NtSetEvent(handle: HANDLE, previous: *mut i32) -> NTSTATUS;
    fn NtResetEvent(handle: HANDLE, previous: *mut i32) -> NTSTATUS;
    fn NtCreateMutant(handle: *mut HANDLE, access: u32, attributes: *const c_void, owned: u8) -> NTSTATUS;
    fn NtReleaseMutant(handle: HANDLE, previous: *mut i32) -> NTSTATUS;
    fn NtCreateSemaphore(handle: *mut HANDLE, access: u32, attributes: *const c_void, initial: i32, maximum: i32) -> NTSTATUS;
    fn NtReleaseSemaphore(handle: HANDLE, count: i32, previous: *mut i32) -> NTSTATUS;
    fn NtWaitForMultipleObjects(count: u32, handles: *const HANDLE, wait_type: u32, alertable: u8, timeout: *const i64) -> NTSTATUS;
}

/// Log on the host that a stubbed function was called, and set the last error as
/// for STATUS_NOT_IMPLEMENTED.
fn not_implemented(name: &str) {
    // SAFETY: plain ntdll calls with a valid string.
    unsafe {
        let status = BathyalNotImplemented(name.as_ptr(), name.len());
        set_last_error(RtlNtStatusToDosError(status));
    }
}

/// The current thread's TEB, read through GS as Windows code does.
fn teb() -> *mut TEB {
    rt::teb() as *mut TEB
}

fn set_last_error(error: u32) {
    // SAFETY: the TEB is mapped and owned by this thread.
    unsafe { (*teb()).Reserved2[abi::TEB_LAST_ERROR_SLOT] = error as usize as *mut c_void };
}

fn fail(status: NTSTATUS) -> BOOL {
    // SAFETY: plain function in ntdll.
    set_last_error(unsafe { RtlNtStatusToDosError(status) });
    FALSE
}

#[unsafe(no_mangle)]
pub extern "system" fn GetLastError() -> u32 {
    // SAFETY: the TEB is mapped and owned by this thread.
    unsafe { (*teb()).Reserved2[abi::TEB_LAST_ERROR_SLOT] as usize as u32 }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetStdHandle(which: STD_HANDLE) -> HANDLE {
    let slot = match which {
        STD_INPUT_HANDLE => 0,
        STD_OUTPUT_HANDLE => 1,
        STD_ERROR_HANDLE => 2,
        _ => {
            set_last_error(ERROR_INVALID_HANDLE);
            return INVALID_HANDLE_VALUE;
        }
    };
    // SAFETY: Bathyal builds the PEB and process parameters before guest code runs.
    unsafe { (*(*(*teb()).ProcessEnvironmentBlock).ProcessParameters).Reserved2[abi::PARAMS_STD_HANDLE_SLOT + slot] }
}

/// # Safety
/// `buffer` must hold `chars` UTF-16 units; `written` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WriteConsoleW(console: HANDLE, buffer: *const c_void, chars: u32, written: *mut u32, _reserved: *const c_void) -> BOOL {
    let mut iosb = IO_STATUS_BLOCK { Anonymous: unsafe { core::mem::zeroed() }, Information: 0 };
    let Some(bytes) = chars.checked_mul(2) else {
        return fail(windows_sys::Win32::Foundation::STATUS_INVALID_PARAMETER);
    };
    // SAFETY: arguments pass through to ntdll; Bathyal checks the handle.
    let status = unsafe {
        NtDeviceIoControlFile(console, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut iosb, abi::IOCTL_BATHYAL_CONSOLE_WRITE, buffer, bytes, ptr::null_mut(), 0)
    };
    if status < 0 {
        return fail(status);
    }
    if !written.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *written = (iosb.Information / 2) as u32 };
    }
    TRUE
}

/// # Safety
/// `buffer` must hold `length` bytes; `written` and `overlapped` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WriteFile(file: HANDLE, buffer: *const c_void, length: u32, written: *mut u32, overlapped: *mut OVERLAPPED) -> BOOL {
    // Documented: WriteFile zeroes *written before doing any work.
    if !written.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *written = 0 };
    }
    let (event, offset) = if overlapped.is_null() {
        (ptr::null_mut(), ptr::null())
    } else {
        // Bathyal answers overlapped writes with STATUS_NOT_IMPLEMENTED for now.
        // SAFETY: caller-provided OVERLAPPED.
        unsafe { ((*overlapped).hEvent, ptr::addr_of!((*overlapped).Anonymous).cast::<i64>()) }
    };
    let mut iosb = IO_STATUS_BLOCK { Anonymous: unsafe { core::mem::zeroed() }, Information: 0 };
    // SAFETY: arguments pass through to ntdll; Bathyal checks the handle.
    let status = unsafe { NtWriteFile(file, event, ptr::null_mut(), ptr::null_mut(), &mut iosb, buffer, length, offset, ptr::null()) };
    if status < 0 {
        return fail(status);
    }
    if !written.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *written = iosb.Information as u32 };
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn ExitProcess(code: u32) -> ! {
    // SAFETY: -1 is the current-process pseudo handle.
    unsafe { BathyalFlsExit() };
    // SAFETY: as above.
    unsafe { NtTerminateProcess(-1isize as HANDLE, code as NTSTATUS) };
    // NtTerminateProcess on the current process does not return.
    // SAFETY: ud2 only raises an invalid-opcode fault.
    unsafe { asm!("ud2", options(noreturn)) }
}

// ---- M2: imports of MinGW's default CRT startup ----

fn current_thread_id() -> HANDLE {
    // SAFETY: the TEB is mapped and owned by this thread.
    unsafe { (*teb()).Reserved1[abi::TEB_CLIENT_ID_SLOT + 1] }
}

// Critical sections. Field values follow the documented Vista-and-later layout:
// LockCount is -1 when free and -2 when held with no waiters. Bathyal uses LockCount
// as the word waiters block on, and sets it to -6 (one waiter, in that layout) while
// any thread may be waiting, without counting them. The spin count is ignored.

const CS_FREE: u32 = -1i32 as u32;
const CS_HELD: u32 = -2i32 as u32;
const CS_CONTENDED: u32 = -6i32 as u32;

/// The section's lock word and owner, as atomics.
///
/// # Safety
/// `section` must point to a CRITICAL_SECTION.
unsafe fn cs_parts<'a>(section: *mut CRITICAL_SECTION) -> (&'a AtomicU32, &'a AtomicPtr<c_void>) {
    // SAFETY: both fields are naturally aligned inside the section.
    unsafe {
        (
            &*(ptr::addr_of_mut!((*section).LockCount) as *const AtomicU32),
            &*(ptr::addr_of_mut!((*section).OwningThread) as *const AtomicPtr<c_void>),
        )
    }
}

/// # Safety
/// `section` must point to writable memory for a CRITICAL_SECTION.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeCriticalSection(section: *mut CRITICAL_SECTION) {
    // SAFETY: caller-provided section.
    unsafe {
        ptr::write_bytes(section, 0, 1);
        (*section).LockCount = -1;
    }
}

/// The spin count is ignored, and so are the flags: Bathyal keeps no debug
/// information about a section, which is what they are about.
///
/// # Safety
/// `section` must point to writable memory for a CRITICAL_SECTION.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeCriticalSectionEx(section: *mut CRITICAL_SECTION, _spin_count: u32, _flags: u32) -> BOOL {
    // SAFETY: caller contract.
    unsafe { InitializeCriticalSection(section) };
    TRUE
}

/// # Safety
/// `section` must be an initialized CRITICAL_SECTION.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn EnterCriticalSection(section: *mut CRITICAL_SECTION) {
    let me = current_thread_id();
    // SAFETY: caller-provided section.
    unsafe {
        let (lock, owner) = cs_parts(section);
        if owner.load(Ordering::Relaxed) == me {
            (*section).RecursionCount += 1;
            return;
        }
        if lock.compare_exchange(CS_FREE, CS_HELD, Ordering::Acquire, Ordering::Relaxed).is_err() {
            while lock.swap(CS_CONTENDED, Ordering::Acquire) != CS_FREE {
                BathyalWaitOnAddress(lock.as_ptr(), CS_CONTENDED, ptr::null());
            }
        }
        owner.store(me, Ordering::Relaxed);
        (*section).RecursionCount = 1;
    }
}

/// # Safety
/// `section` must be an initialized CRITICAL_SECTION.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn TryEnterCriticalSection(section: *mut CRITICAL_SECTION) -> BOOL {
    let me = current_thread_id();
    // SAFETY: caller-provided section.
    unsafe {
        let (lock, owner) = cs_parts(section);
        if owner.load(Ordering::Relaxed) == me {
            (*section).RecursionCount += 1;
            return TRUE;
        }
        if lock.compare_exchange(CS_FREE, CS_HELD, Ordering::Acquire, Ordering::Relaxed).is_err() {
            return FALSE;
        }
        owner.store(me, Ordering::Relaxed);
        (*section).RecursionCount = 1;
    }
    TRUE
}

/// # Safety
/// `section` must be an initialized CRITICAL_SECTION owned by this thread.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LeaveCriticalSection(section: *mut CRITICAL_SECTION) {
    // SAFETY: caller-provided section.
    unsafe {
        let (lock, owner) = cs_parts(section);
        (*section).RecursionCount -= 1;
        if (*section).RecursionCount > 0 {
            return;
        }
        (*section).RecursionCount = 0;
        owner.store(ptr::null_mut(), Ordering::Relaxed);
        if lock.swap(CS_FREE, Ordering::Release) == CS_CONTENDED {
            BathyalWakeAddress(lock.as_ptr(), 1);
        }
    }
}

/// # Safety
/// `section` must be an initialized CRITICAL_SECTION that no thread holds.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DeleteCriticalSection(_section: *mut CRITICAL_SECTION) {
    // Nothing to release: Bathyal's sections own no kernel objects.
}

// Slim reader/writer locks, exclusive mode only so far. The lock is pointer-sized
// and zero when free (SRWLOCK_INIT); Bathyal uses its low 32 bits as the word
// waiters block on: 0 free, 1 held, 2 held with possible waiters.

/// # Safety
/// `lock` must point to an SRWLOCK.
unsafe fn srw_word<'a>(lock: *mut SRWLOCK) -> &'a AtomicU32 {
    // SAFETY: the lock is pointer-aligned, so its low half is u32-aligned.
    unsafe { &*(lock as *const AtomicU32) }
}

/// # Safety
/// `lock` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeSRWLock(lock: *mut SRWLOCK) {
    // SAFETY: caller contract.
    unsafe { *lock = SRWLOCK { Ptr: ptr::null_mut() } };
}

/// # Safety
/// `lock` must be an initialized SRWLOCK.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn AcquireSRWLockExclusive(lock: *mut SRWLOCK) {
    // SAFETY: caller contract.
    let word = unsafe { srw_word(lock) };
    if word.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        while word.swap(2, Ordering::Acquire) != 0 {
            // SAFETY: plain ntdll call on a live word.
            unsafe { BathyalWaitOnAddress(word.as_ptr(), 2, ptr::null()) };
        }
    }
}

/// # Safety
/// `lock` must be an initialized SRWLOCK.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn TryAcquireSRWLockExclusive(lock: *mut SRWLOCK) -> u8 {
    // SAFETY: caller contract.
    let word = unsafe { srw_word(lock) };
    u8::from(word.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok())
}

/// # Safety
/// `lock` must be an SRWLOCK this thread holds exclusively.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ReleaseSRWLockExclusive(lock: *mut SRWLOCK) {
    // SAFETY: caller contract.
    let word = unsafe { srw_word(lock) };
    if word.swap(0, Ordering::Release) == 2 {
        // SAFETY: plain ntdll call on a live word.
        unsafe { BathyalWakeAddress(word.as_ptr(), 1) };
    }
}

// ---- Threads ----

#[unsafe(no_mangle)]
pub extern "system" fn SetLastError(error: u32) {
    set_last_error(error);
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentThreadId() -> u32 {
    current_thread_id() as usize as u32
}

/// # Safety
/// `start` must be a thread start routine; `id` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateThread(
    attributes: *const c_void,
    stack_size: usize,
    start: LPTHREAD_START_ROUTINE,
    parameter: *const c_void,
    flags: THREAD_CREATION_FLAGS,
    id: *mut u32,
) -> HANDLE {
    if !attributes.is_null() || flags & !STACK_SIZE_PARAM_IS_A_RESERVATION != 0 {
        not_implemented("kernel32.CreateThread with security attributes or creation flags");
        return ptr::null_mut();
    }
    let Some(start) = start else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    };
    // The size is the commit, unless the flag makes it the reservation.
    let (commit, reserve) = if flags & STACK_SIZE_PARAM_IS_A_RESERVATION != 0 { (0, stack_size) } else { (stack_size, 0) };
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: plain ntdll call with valid out pointers.
    let status = unsafe { BathyalCreateThread(start as usize, parameter, 0, commit, reserve, &mut handle, id) };
    if succeeded(status) { handle } else { ptr::null_mut() }
}

#[unsafe(no_mangle)]
pub extern "system" fn ExitThread(code: u32) -> ! {
    // SAFETY: plain ntdll call; does not return.
    unsafe { RtlExitUserThread(code) }
}

/// # Safety
/// `code` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetExitCodeThread(thread: HANDLE, code: *mut u32) -> BOOL {
    // SAFETY: plain ntdll call; caller-provided out pointer.
    let status = unsafe { NtQueryInformationThread(thread, abi::THREAD_INFO_BATHYAL_EXIT_STATUS, code.cast(), 4, ptr::null_mut()) };
    if succeeded(status) { TRUE } else { FALSE }
}

/// An NT relative interval for `milliseconds`, or `None` for INFINITE.
fn interval(milliseconds: u32) -> Option<i64> {
    (milliseconds != INFINITE).then(|| -(i64::from(milliseconds) * 10_000))
}

/// A wait's NTSTATUS as a Win32 wait result: the success codes share their values
/// (WAIT_OBJECT_0 + n, WAIT_ABANDONED_0 + n, WAIT_TIMEOUT).
fn wait_result(status: NTSTATUS) -> WAIT_EVENT {
    if succeeded(status) { status as u32 } else { WAIT_FAILED }
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn WaitForSingleObject(handle: HANDLE, milliseconds: u32) -> WAIT_EVENT {
    let timeout = interval(milliseconds);
    let timeout_ptr = timeout.as_ref().map_or(ptr::null(), |t| t as *const i64);
    // SAFETY: plain ntdll call.
    wait_result(unsafe { NtWaitForSingleObject(handle, 0, timeout_ptr) })
}

/// Alertable waits are not implemented: Bathyal has no APCs yet.
// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn WaitForSingleObjectEx(handle: HANDLE, milliseconds: u32, alertable: BOOL) -> WAIT_EVENT {
    if alertable != FALSE {
        not_implemented("kernel32.WaitForSingleObjectEx (alertable)");
        return WAIT_FAILED;
    }
    WaitForSingleObject(handle, milliseconds)
}

/// # Safety
/// `handles` must hold `count` handles.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WaitForMultipleObjects(count: u32, handles: *const HANDLE, all: BOOL, milliseconds: u32) -> WAIT_EVENT {
    let timeout = interval(milliseconds);
    let timeout_ptr = timeout.as_ref().map_or(ptr::null(), |t| t as *const i64);
    let wait_type = if all != FALSE { 0 } else { 1 };
    // SAFETY: plain ntdll call; caller-provided array.
    wait_result(unsafe { NtWaitForMultipleObjects(count, handles, wait_type, 0, timeout_ptr) })
}

// ---- Events, mutexes, semaphores (unnamed only, default security) ----

/// Refuse what Bathyal does not support yet: security attributes and names.
fn unnamed(call: &str, attributes: *const c_void, name: *const u16) -> bool {
    if attributes.is_null() && name.is_null() {
        return true;
    }
    not_implemented(call);
    false
}

/// Return a new handle, or null with the last error set.
fn created(status: NTSTATUS, handle: HANDLE) -> HANDLE {
    if succeeded(status) { handle } else { ptr::null_mut() }
}

/// # Safety
/// `name` must be null (named events are not supported).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateEventW(attributes: *const c_void, manual: BOOL, initial: BOOL, name: *const u16) -> HANDLE {
    if !unnamed("kernel32.CreateEventW with attributes or a name", attributes, name) {
        return ptr::null_mut();
    }
    let mut handle = ptr::null_mut();
    let kind = if manual != FALSE { 0 } else { 1 };
    // SAFETY: plain ntdll call with a valid out pointer.
    created(unsafe { NtCreateEvent(&mut handle, EVENT_ALL_ACCESS, ptr::null(), kind, u8::from(initial != FALSE)) }, handle)
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn SetEvent(event: HANDLE) -> BOOL {
    // SAFETY: plain ntdll call.
    if succeeded(unsafe { NtSetEvent(event, ptr::null_mut()) }) { TRUE } else { FALSE }
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn ResetEvent(event: HANDLE) -> BOOL {
    // SAFETY: plain ntdll call.
    if succeeded(unsafe { NtResetEvent(event, ptr::null_mut()) }) { TRUE } else { FALSE }
}

/// # Safety
/// `name` must be null (named mutexes are not supported).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateMutexW(attributes: *const c_void, owned: BOOL, name: *const u16) -> HANDLE {
    if !unnamed("kernel32.CreateMutexW with attributes or a name", attributes, name) {
        return ptr::null_mut();
    }
    let mut handle = ptr::null_mut();
    // SAFETY: plain ntdll call with a valid out pointer.
    created(unsafe { NtCreateMutant(&mut handle, MUTEX_ALL_ACCESS, ptr::null(), u8::from(owned != FALSE)) }, handle)
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn ReleaseMutex(mutex: HANDLE) -> BOOL {
    // SAFETY: plain ntdll call.
    if succeeded(unsafe { NtReleaseMutant(mutex, ptr::null_mut()) }) { TRUE } else { FALSE }
}

/// # Safety
/// `name` must be null (named semaphores are not supported).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateSemaphoreW(attributes: *const c_void, initial: i32, maximum: i32, name: *const u16) -> HANDLE {
    if !unnamed("kernel32.CreateSemaphoreW with attributes or a name", attributes, name) {
        return ptr::null_mut();
    }
    let mut handle = ptr::null_mut();
    // SAFETY: plain ntdll call with a valid out pointer.
    created(unsafe { NtCreateSemaphore(&mut handle, SEMAPHORE_ALL_ACCESS, ptr::null(), initial, maximum) }, handle)
}

/// # Safety
/// `previous` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ReleaseSemaphore(semaphore: HANDLE, count: i32, previous: *mut i32) -> BOOL {
    // SAFETY: plain ntdll call; caller-provided out pointer.
    if succeeded(unsafe { NtReleaseSemaphore(semaphore, count, previous) }) { TRUE } else { FALSE }
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn CloseHandle(handle: HANDLE) -> BOOL {
    // SAFETY: plain ntdll call.
    if succeeded(unsafe { NtClose(handle) }) { TRUE } else { FALSE }
}

#[unsafe(no_mangle)]
pub extern "system" fn Sleep(milliseconds: u32) {
    let delay = interval(milliseconds).unwrap_or(i64::MIN);
    loop {
        // SAFETY: plain ntdll call.
        unsafe { NtDelayExecution(0, &delay) };
        if milliseconds != INFINITE {
            return;
        }
    }
}

// TLS slots: the TEB's 64 TlsSlots; the expansion slots are not supported. Unlike
// Windows, TlsAlloc and TlsFree clear the slot only in the calling thread.

static TLS_IN_USE: AtomicU64 = AtomicU64::new(0);

fn tls_slot(index: u32) -> Option<*mut *mut c_void> {
    // SAFETY: the TEB is mapped and owned by this thread.
    let slots = unsafe { &mut (*teb()).TlsSlots };
    slots.get_mut(index as usize).map(|s| s as *mut *mut c_void)
}

#[unsafe(no_mangle)]
pub extern "system" fn TlsAlloc() -> u32 {
    let mut used = TLS_IN_USE.load(Ordering::Relaxed);
    loop {
        let index = (!used).trailing_zeros();
        if index >= 64 {
            set_last_error(ERROR_NO_MORE_ITEMS);
            return TLS_OUT_OF_INDEXES;
        }
        match TLS_IN_USE.compare_exchange(used, used | 1 << index, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => {
                if let Some(slot) = tls_slot(index) {
                    // SAFETY: this thread's TEB slot.
                    unsafe { *slot = ptr::null_mut() };
                }
                return index;
            }
            Err(now) => used = now,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn TlsFree(index: u32) -> BOOL {
    if index >= 64 || TLS_IN_USE.fetch_and(!(1 << index), Ordering::AcqRel) & (1 << index) == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if let Some(slot) = tls_slot(index) {
        // SAFETY: this thread's TEB slot.
        unsafe { *slot = ptr::null_mut() };
    }
    TRUE
}

/// Clears the last error on success, as Windows does.
#[unsafe(no_mangle)]
pub extern "system" fn TlsGetValue(index: u32) -> *mut c_void {
    match tls_slot(index) {
        Some(slot) => {
            set_last_error(ERROR_SUCCESS);
            // SAFETY: this thread's TEB slot.
            unsafe { *slot }
        }
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn TlsSetValue(index: u32, value: *const c_void) -> BOOL {
    match tls_slot(index) {
        Some(slot) => {
            // SAFETY: this thread's TEB slot.
            unsafe { *slot = value.cast_mut() };
            TRUE
        }
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            FALSE
        }
    }
}

// Fiber-local storage, kept in ntdll (its fls.rs).

#[unsafe(no_mangle)]
pub extern "system" fn FlsAlloc(callback: PFLS_CALLBACK_FUNCTION) -> u32 {
    // SAFETY: plain ntdll call.
    let index = unsafe { BathyalFlsAlloc(callback) };
    if index == FLS_OUT_OF_INDEXES {
        set_last_error(ERROR_NO_MORE_ITEMS);
    }
    index
}

#[unsafe(no_mangle)]
pub extern "system" fn FlsFree(index: u32) -> BOOL {
    // SAFETY: plain ntdll call.
    if unsafe { BathyalFlsFree(index) } == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TRUE
}

/// Clears the last error on success, as Windows does.
#[unsafe(no_mangle)]
pub extern "system" fn FlsGetValue(index: u32) -> *mut c_void {
    // SAFETY: ntdll returns null or this thread's value.
    match unsafe { BathyalFlsValue(index).as_ref() } {
        Some(value) => {
            set_last_error(ERROR_SUCCESS);
            *value
        }
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn FlsSetValue(index: u32, value: *const c_void) -> BOOL {
    // SAFETY: ntdll returns null or this thread's value.
    match unsafe { BathyalFlsValue(index).as_mut() } {
        Some(slot) => {
            *slot = value.cast_mut();
            TRUE
        }
        None => {
            set_last_error(ERROR_INVALID_PARAMETER);
            FALSE
        }
    }
}

/// The current-process pseudo-handle.
const CURRENT_PROCESS: HANDLE = -1isize as HANDLE;

/// Set the last error from `status` and return whether it is success.
fn succeeded(status: NTSTATUS) -> bool {
    if status < 0 {
        // SAFETY: plain ntdll call.
        set_last_error(unsafe { RtlNtStatusToDosError(status) });
        false
    } else {
        true
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void {
    let (mut base, mut size) = (address, size);
    // SAFETY: plain ntdll call with local out-parameters.
    let status = unsafe { NtAllocateVirtualMemory(CURRENT_PROCESS, &mut base, 0, &mut size, kind, protect) };
    if succeeded(status) { base } else { ptr::null_mut() }
}

#[unsafe(no_mangle)]
pub extern "system" fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> BOOL {
    // Documented: the size must be 0 with MEM_RELEASE. The NT call does take one.
    if kind == MEM_RELEASE && size != 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    let (mut base, mut size) = (address, size);
    // SAFETY: plain ntdll call with local out-parameters.
    let status = unsafe { NtFreeVirtualMemory(CURRENT_PROCESS, &mut base, &mut size, kind) };
    if succeeded(status) { TRUE } else { FALSE }
}

/// # Safety
/// `old` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> BOOL {
    let (mut base, mut size) = (address, size);
    // SAFETY: plain ntdll call; `old` is the caller's.
    let status = unsafe { NtProtectVirtualMemory(CURRENT_PROCESS, &mut base, &mut size, protect, old) };
    if succeeded(status) { TRUE } else { FALSE }
}

/// Returns the bytes written to `buffer`, or 0 on failure.
///
/// # Safety
/// `buffer` must hold `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn VirtualQuery(address: *const c_void, buffer: *mut MEMORY_BASIC_INFORMATION, length: usize) -> usize {
    let mut returned = 0;
    // SAFETY: plain ntdll call; class 0 is MemoryBasicInformation.
    let status = unsafe { NtQueryVirtualMemory(CURRENT_PROCESS, address, 0, buffer.cast(), length, &mut returned) };
    if succeeded(status) { returned } else { 0 }
}

/// Install a new top-level exception filter and return the previous one. ntdll
/// keeps it and calls it for exceptions no handler took.
#[unsafe(no_mangle)]
pub extern "system" fn SetUnhandledExceptionFilter(filter: LPTOP_LEVEL_EXCEPTION_FILTER) -> LPTOP_LEVEL_EXCEPTION_FILTER {
    // SAFETY: plain ntdll call.
    unsafe { BathyalSetUnhandledExceptionFilter(filter) }
}

#[unsafe(no_mangle)]
pub extern "system" fn AddVectoredExceptionHandler(first: u32, handler: PVECTORED_EXCEPTION_HANDLER) -> *mut c_void {
    // SAFETY: plain ntdll call.
    unsafe { RtlAddVectoredExceptionHandler(first, handler) }
}

// ntdll only compares the handle with the ones it handed out; it never dereferences it.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32 {
    // SAFETY: plain ntdll call.
    unsafe { RtlRemoveVectoredExceptionHandler(handle) }
}

/// Raise a software exception. Windows keeps only EXCEPTION_NONCONTINUABLE of
/// `flags`, and on x64 also marks the exception EXCEPTION_SOFTWARE_ORIGINATE; a
/// 32-bit program under WoW64 does not see that flag (both observed via
/// tests/programs/seh_vectored.c). At most 15 arguments
/// (EXCEPTION_MAXIMUM_PARAMETERS) are kept.
///
/// # Safety
/// `arguments` must hold `count` values, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RaiseException(code: u32, flags: u32, count: u32, arguments: *const usize) {
    // SAFETY: plain data; all-zero is valid.
    let mut record: EXCEPTION_RECORD = unsafe { core::mem::zeroed() };
    record.ExceptionCode = code as NTSTATUS;
    record.ExceptionFlags = flags & EXCEPTION_NONCONTINUABLE;
    if cfg!(target_arch = "x86_64") {
        record.ExceptionFlags |= EXCEPTION_SOFTWARE_ORIGINATE;
    }
    if !arguments.is_null() {
        let n = (count as usize).min(record.ExceptionInformation.len());
        // SAFETY: caller contract.
        unsafe { ptr::copy_nonoverlapping(arguments, record.ExceptionInformation.as_mut_ptr(), n) };
        record.NumberParameters = n as u32;
    }
    // SAFETY: plain call; returns if a handler continues execution. windows-sys
    // declares it as a kernel32 export: kernel32 forwards it to ntdll.
    unsafe { RtlRaiseException(&record) }
}

