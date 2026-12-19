// SPDX-License-Identifier: GPL-3.0-or-later
//! WoW64 system calls: how the 32-bit ntdll reaches Bathyal's 64-bit ABI
//! (`docs/wow64.md`).
//!
//! Original. Each `Nt*` export is a stdcall stub that hands its arguments, the call
//! number and its argument kinds (packed four bits each) to `thunk`. The thunk widens every argument
//! to 64 bits (handles sign-extended, so the pseudo handles -1 and -2 stay -1 and -2),
//! converts the structures whose layout depends on pointer size into their 64-bit
//! form on its own stack, and traps with `int 0x80`: `eax` holds the call number and
//! `edx` points at the 64-bit arguments. Afterwards it copies results back into the
//! caller's 32-bit structures. Everything a 32-bit process owns lies below 2 GB, so
//! a 32-bit pointer is also a valid 64-bit one.

use core::arch::naked_asm;
use core::mem::{size_of, zeroed};

use windows_sys::Wdk::Foundation::{OBJECT_ATTRIBUTES, OBJECT_ATTRIBUTES64};
use windows_sys::Wdk::System::SystemServices::IO_STATUS_BLOCK64;
use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_NOT_IMPLEMENTED, UNICODE_STRING};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Kernel::STRING64;

/// How one argument crosses from 32 to 64 bits.
pub mod kind {
    /// A value or a pointer to data whose layout is the same at both sizes: zero-extended.
    pub const VALUE: u8 = 0;
    /// A handle: sign-extended.
    pub const HANDLE: u8 = 1;
    /// A pointer to a pointer-sized value read and written by the call (an address,
    /// a size, a returned handle): passed as a pointer to a 64-bit copy.
    pub const POINTER_SIZED: u8 = 2;
    /// `*IO_STATUS_BLOCK`, written by the call.
    pub const IO_STATUS: u8 = 3;
    /// `*OBJECT_ATTRIBUTES`, read by the call.
    pub const OBJECT_ATTRIBUTES: u8 = 4;
    /// `*UNICODE_STRING`, read by the call.
    pub const UNICODE_STRING: u8 = 5;
    /// `*HANDLE` array whose length is the call's first argument, read by the call.
    pub const HANDLE_ARRAY: u8 = 6;
    /// Not converted yet: the call logs STATUS_NOT_IMPLEMENTED if the argument is
    /// not null.
    pub const UNSUPPORTED: u8 = 7;
}

/// Most arguments any call takes.
const MAX_ARGS: usize = 12;
/// Most handles one wait takes (`MAXIMUM_WAIT_OBJECTS`).
const MAX_HANDLES: usize = crate::abi::MAXIMUM_WAIT_OBJECTS;

/// The true size of a 64-bit OBJECT_ATTRIBUTES. windows-sys declares the two security
/// fields of `OBJECT_ATTRIBUTES64` as native pointers, which are 4 bytes on x86, so
/// the struct is padded to this size; Bathyal ignores those fields and they stay null.
const OBJECT_ATTRIBUTES64_SIZE: usize = 48;

#[repr(C)]
struct ObjectAttributes64 {
    attributes: OBJECT_ATTRIBUTES64,
    _rest: [u8; OBJECT_ATTRIBUTES64_SIZE - size_of::<OBJECT_ATTRIBUTES64>()],
}

/// The 64-bit copies one call's arguments point at.
struct Scratch {
    args: [u64; MAX_ARGS],
    pointer_sized: [u64; MAX_ARGS],
    io_status: IO_STATUS_BLOCK64,
    object_attributes: ObjectAttributes64,
    object_name: STRING64,
    unicode: STRING64,
    handles: [u64; MAX_HANDLES],
}

fn widen_string(s: &UNICODE_STRING) -> STRING64 {
    STRING64 { Length: s.Length, MaximumLength: s.MaximumLength, Buffer: s.Buffer as usize as u64 }
}

fn sign_extend(v: u32) -> u64 {
    v as i32 as i64 as u64
}

/// Trap into Bathyal with a call number and its 64-bit arguments.
///
/// # Safety
/// `args` must hold the call's arguments in Bathyal's 64-bit ABI.
unsafe fn trap(number: u32, args: *const u64) -> NTSTATUS {
    let status: i32;
    // SAFETY: caller contract; Bathyal answers the trap and returns the status in eax.
    unsafe { core::arch::asm!("int 0x80", inlateout("eax") number as i32 => status, in("edx") args, options(nostack)) };
    status
}

/// Convert a 32-bit call's arguments, make it and copy its results back.
///
/// # Safety
/// `args` must hold `count` stack arguments described by `kinds`, as a stub received
/// them from its caller.
unsafe extern "C" fn thunk(number: u32, packed: u64, count: u32, args: *const u32) -> NTSTATUS {
    let count = count as usize;
    let mut kinds = [0u8; MAX_ARGS];
    for (i, k) in kinds.iter_mut().enumerate().take(count) {
        *k = (packed >> (4 * i)) as u8 & 0xF;
    }
    let kinds = &kinds[..count];
    // SAFETY: caller contract: the stub passes its own stack arguments.
    let args = unsafe { core::slice::from_raw_parts(args, count) };
    // SAFETY: plain data; all-zero is valid.
    let mut s: Scratch = unsafe { zeroed() };
    for (i, (&k, &a)) in kinds.iter().zip(args).enumerate() {
        let p = a as usize;
        s.args[i] = match k {
            kind::HANDLE => sign_extend(a),
            _ if p == 0 => 0,
            kind::POINTER_SIZED => {
                // SAFETY: the caller's pointer-sized value.
                s.pointer_sized[i] = u64::from(unsafe { *(p as *const u32) });
                &s.pointer_sized[i] as *const u64 as u64
            }
            kind::IO_STATUS => &s.io_status as *const IO_STATUS_BLOCK64 as u64,
            kind::OBJECT_ATTRIBUTES => {
                // SAFETY: the caller's OBJECT_ATTRIBUTES, in its native 32-bit layout.
                let oa = unsafe { &*(p as *const OBJECT_ATTRIBUTES) };
                let mut name = 0;
                if !oa.ObjectName.is_null() {
                    // SAFETY: the caller's UNICODE_STRING.
                    s.object_name = widen_string(unsafe { &*oa.ObjectName });
                    name = &s.object_name as *const STRING64 as u64;
                }
                let a64 = &mut s.object_attributes.attributes;
                a64.Length = OBJECT_ATTRIBUTES64_SIZE as u32;
                a64.RootDirectory = sign_extend(oa.RootDirectory as usize as u32);
                a64.ObjectName = name;
                a64.Attributes = oa.Attributes;
                &s.object_attributes as *const ObjectAttributes64 as u64
            }
            kind::UNICODE_STRING => {
                // SAFETY: the caller's UNICODE_STRING.
                s.unicode = widen_string(unsafe { &*(p as *const UNICODE_STRING) });
                &s.unicode as *const STRING64 as u64
            }
            kind::HANDLE_ARRAY => {
                let n = (args[0] as usize).min(MAX_HANDLES);
                for j in 0..n {
                    // SAFETY: the caller's array of `args[0]` handles.
                    s.handles[j] = sign_extend(unsafe { *(p as *const u32).add(j) });
                }
                s.handles.as_ptr() as u64
            }
            kind::UNSUPPORTED => return not_implemented("a WoW64 argument Bathyal does not convert yet"),
            _ => u64::from(a),
        };
    }
    // SAFETY: the arguments are in the 64-bit ABI.
    let status = unsafe { trap(number, s.args.as_ptr()) };
    for (i, (&k, &a)) in kinds.iter().zip(args).enumerate() {
        let p = a as usize;
        if p == 0 {
            continue;
        }
        match k {
            // SAFETY: the caller's pointer-sized value; Bathyal keeps 32-bit
            // processes below 4 GB, so the result fits.
            kind::POINTER_SIZED => unsafe { *(p as *mut u32) = s.pointer_sized[i] as u32 },
            kind::IO_STATUS => {
                // SAFETY: the union's status member is what Bathyal writes.
                let status = unsafe { s.io_status.Anonymous.Status };
                // SAFETY: the caller's IO_STATUS_BLOCK, in its 32-bit layout.
                unsafe {
                    let io = &mut *(p as *mut IO_STATUS_BLOCK);
                    io.Anonymous.Status = status;
                    io.Information = s.io_status.Information as usize;
                }
            }
            _ => {}
        }
    }
    status
}

/// Pack argument kinds four bits each, the first argument lowest.
const fn pack(kinds: &[u8]) -> u64 {
    assert!(kinds.len() <= MAX_ARGS);
    let mut packed = 0;
    let mut i = 0;
    while i < kinds.len() {
        packed |= (kinds[i] as u64) << (4 * i);
        i += 1;
    }
    packed
}

/// Define `Nt*` exports as stdcall stubs over `thunk`: each passes its call number,
/// packed argument kinds, argument count and stack arguments, and pops the arguments
/// on return.
macro_rules! wow64_calls {
    ($($name:ident = $number:expr, [$($k:ident),* $(,)?];)*) => {$(
        #[allow(non_snake_case)]
        mod $name {
            use super::kind::*;
            pub const COUNT: usize = [$($k),*].len();
            pub const KINDS: u64 = super::pack(&[$($k),*]);
        }
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub extern "system" fn $name() {
            naked_asm!(
                "lea eax, [esp + 4]",
                "push eax",
                "push {count}",
                "push {kinds_high}",
                "push {kinds_low}",
                "push {number}",
                "call {thunk}",
                "add esp, 20",
                "ret {bytes}",
                count = const $name::COUNT,
                kinds_high = const $name::KINDS >> 32,
                kinds_low = const $name::KINDS & 0xFFFF_FFFF,
                number = const $number,
                thunk = sym thunk,
                bytes = const 4 * $name::COUNT,
            )
        }
    )*};
}

use crate::abi;

wow64_calls! {
    NtTerminateProcess = abi::NT_TERMINATE_PROCESS, [HANDLE, VALUE];
    NtWriteFile = abi::NT_WRITE_FILE, [HANDLE, HANDLE, VALUE, VALUE, IO_STATUS, VALUE, VALUE, VALUE, VALUE];
    NtDeviceIoControlFile = abi::NT_DEVICE_IO_CONTROL_FILE, [HANDLE, HANDLE, VALUE, VALUE, IO_STATUS, VALUE, VALUE, VALUE, VALUE, VALUE];
    NtAllocateVirtualMemory = abi::NT_ALLOCATE_VIRTUAL_MEMORY, [HANDLE, POINTER_SIZED, VALUE, POINTER_SIZED, VALUE, VALUE];
    NtFreeVirtualMemory = abi::NT_FREE_VIRTUAL_MEMORY, [HANDLE, POINTER_SIZED, POINTER_SIZED, VALUE];
    NtProtectVirtualMemory = abi::NT_PROTECT_VIRTUAL_MEMORY, [HANDLE, POINTER_SIZED, POINTER_SIZED, VALUE, VALUE];
    NtQueryVirtualMemory = abi::NT_QUERY_VIRTUAL_MEMORY, [HANDLE, VALUE, VALUE, UNSUPPORTED, VALUE, POINTER_SIZED];
    NtContinue = abi::NT_CONTINUE, [UNSUPPORTED, VALUE];
    NtRaiseException = abi::NT_RAISE_EXCEPTION, [UNSUPPORTED, UNSUPPORTED, VALUE];
    NtTerminateThread = abi::NT_TERMINATE_THREAD, [HANDLE, VALUE];
    NtWaitForSingleObject = abi::NT_WAIT_FOR_SINGLE_OBJECT, [HANDLE, VALUE, VALUE];
    NtClose = abi::NT_CLOSE, [HANDLE];
    NtQueryInformationThread = abi::NT_QUERY_INFORMATION_THREAD, [HANDLE, VALUE, VALUE, VALUE, VALUE];
    NtDelayExecution = abi::NT_DELAY_EXECUTION, [VALUE, VALUE];
    NtCreateEvent = abi::NT_CREATE_EVENT, [POINTER_SIZED, VALUE, OBJECT_ATTRIBUTES, VALUE, VALUE];
    NtSetEvent = abi::NT_SET_EVENT, [HANDLE, VALUE];
    NtResetEvent = abi::NT_RESET_EVENT, [HANDLE, VALUE];
    NtCreateMutant = abi::NT_CREATE_MUTANT, [POINTER_SIZED, VALUE, OBJECT_ATTRIBUTES, VALUE];
    NtReleaseMutant = abi::NT_RELEASE_MUTANT, [HANDLE, VALUE];
    NtCreateSemaphore = abi::NT_CREATE_SEMAPHORE, [POINTER_SIZED, VALUE, OBJECT_ATTRIBUTES, VALUE, VALUE];
    NtReleaseSemaphore = abi::NT_RELEASE_SEMAPHORE, [HANDLE, VALUE, VALUE];
    NtWaitForMultipleObjects = abi::NT_WAIT_FOR_MULTIPLE_OBJECTS, [VALUE, HANDLE_ARRAY, VALUE, VALUE, VALUE];
    NtCreateFile = abi::NT_CREATE_FILE, [POINTER_SIZED, VALUE, OBJECT_ATTRIBUTES, IO_STATUS, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE, VALUE];
    NtOpenFile = abi::NT_OPEN_FILE, [POINTER_SIZED, VALUE, OBJECT_ATTRIBUTES, IO_STATUS, VALUE, VALUE];
    NtReadFile = abi::NT_READ_FILE, [HANDLE, HANDLE, VALUE, VALUE, IO_STATUS, VALUE, VALUE, VALUE, VALUE];
    NtQueryInformationFile = abi::NT_QUERY_INFORMATION_FILE, [HANDLE, IO_STATUS, VALUE, VALUE, VALUE];
    NtSetInformationFile = abi::NT_SET_INFORMATION_FILE, [HANDLE, IO_STATUS, VALUE, VALUE, VALUE];
    NtQueryDirectoryFile = abi::NT_QUERY_DIRECTORY_FILE, [HANDLE, HANDLE, VALUE, VALUE, IO_STATUS, VALUE, VALUE, VALUE, VALUE, UNICODE_STRING, VALUE];
    NtDeleteFile = abi::NT_DELETE_FILE, [OBJECT_ATTRIBUTES];
    NtQuerySystemTime = abi::NT_QUERY_SYSTEM_TIME, [VALUE];
    NtQueryPerformanceCounter = abi::NT_QUERY_PERFORMANCE_COUNTER, [VALUE, VALUE];
    NtQuerySystemInformation = abi::NT_QUERY_SYSTEM_INFORMATION, [VALUE, UNSUPPORTED, VALUE, VALUE];
    NtFlushBuffersFile = abi::NT_FLUSH_BUFFERS_FILE, [HANDLE, IO_STATUS];
    NtLockFile = abi::NT_LOCK_FILE, [HANDLE, HANDLE, VALUE, VALUE, IO_STATUS, VALUE, VALUE, VALUE, VALUE, VALUE];
    NtUnlockFile = abi::NT_UNLOCK_FILE, [HANDLE, IO_STATUS, VALUE, VALUE, VALUE];
    NtQueryVolumeInformationFile = abi::NT_QUERY_VOLUME_INFORMATION_FILE, [HANDLE, IO_STATUS, VALUE, VALUE, VALUE];
    BathyalCreateThread = abi::NT_BATHYAL_CREATE_THREAD, [VALUE, VALUE, VALUE, VALUE, VALUE, POINTER_SIZED, VALUE];
    BathyalWaitOnAddress = abi::NT_BATHYAL_WAIT_ON_ADDRESS, [VALUE, VALUE, VALUE];
    BathyalWakeAddress = abi::NT_BATHYAL_WAKE_ADDRESS, [VALUE, VALUE];
    BathyalNotImplemented = abi::NT_BATHYAL_NOT_IMPLEMENTED, [VALUE, VALUE];
}

/// Report STATUS_NOT_IMPLEMENTED for `what`, through the host's log.
pub fn not_implemented(what: &str) -> NTSTATUS {
    let args = [what.as_ptr() as usize as u64, what.len() as u64];
    // SAFETY: BathyalNotImplemented takes a string pointer and length.
    let _ = unsafe { trap(abi::NT_BATHYAL_NOT_IMPLEMENTED, args.as_ptr()) };
    STATUS_NOT_IMPLEMENTED
}
