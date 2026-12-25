// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! WoW64 system calls: how the 32-bit ntdll reaches Bathyal's 64-bit ABI
//! (`docs/wow64.md`).
//!
//! Original. Each `Nt*` export is a stdcall stub that hands its arguments, the call
//! number and its argument kinds (packed four bits each) to `thunk`. The thunk widens every argument
//! to 64 bits (handles sign-extended, so the pseudo handles -1 and -2 stay -1 and -2),
//! converts the structures whose layout depends on pointer size into their 64-bit
//! form on its own stack, and far-calls the host's 64-bit stub (ADR-011): `eax` holds
//! the call number and `edx` points at the 64-bit arguments; the stub runs `syscall`
//! as a 64-bit ntdll stub would. Afterwards it copies results back into the
//! caller's 32-bit structures. Everything a 32-bit process owns lies below 2 GB, so
//! a 32-bit pointer is also a valid 64-bit one.

use core::arch::naked_asm;
use core::ffi::c_void;
use core::mem::{offset_of, size_of, zeroed, MaybeUninit};
use core::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Wdk::Foundation::{OBJECT_ATTRIBUTES, OBJECT_ATTRIBUTES64};
use windows_sys::Wdk::Storage::FileSystem::FILE_RENAME_INFORMATION;
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION32, MEMORY_BASIC_INFORMATION64};
use windows_sys::Wdk::System::SystemInformation::SystemBasicInformation;
use windows_sys::Wdk::System::SystemServices::IO_STATUS_BLOCK64;
use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_INFO_LENGTH_MISMATCH, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, UNICODE_STRING};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Kernel::STRING64;
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_BASIC_INFORMATION;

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
    /// NtQueryVirtualMemory's buffer: the information class is the argument before,
    /// the buffer length the one after. MemoryBasicInformation only.
    pub const MEMORY_INFO: u8 = 7;
    /// NtSetInformationFile's buffer: its length is the argument after, the class
    /// two after. FileRenameInformation and FileLinkInformation are widened; other
    /// classes Bathyal sets have one layout at both sizes.
    pub const SET_FILE_INFO: u8 = 8;
    /// NtQuerySystemInformation's buffer: the information class is the argument
    /// before, the buffer length the one after, the returned length (a pointer, may be
    /// null) two after. SystemBasicInformation only.
    pub const SYSTEM_INFO: u8 = 9;
}

/// `FileRenameInformation` and `FileLinkInformation`: both take the
/// FILE_RENAME_INFORMATION layout.
const FILE_RENAME_INFORMATION_CLASS: u32 = 10;
const FILE_LINK_INFORMATION_CLASS: u32 = 11;

/// FILE_RENAME_INFORMATION in the 64-bit layout, which windows-sys gives only for
/// the target being built: the flags union, then RootDirectory (a handle, so 8 bytes
/// at offset 8), FileNameLength, FileName. The asserts tie the field order to the
/// native x86 type, where each field is 4 bytes.
const RENAME64_ROOT: usize = 8;
const RENAME64_LENGTH: usize = 16;
const RENAME64_NAME: usize = 20;
const _: () = assert!(
    offset_of!(FILE_RENAME_INFORMATION, RootDirectory) == 4
        && offset_of!(FILE_RENAME_INFORMATION, FileNameLength) == 8
        && offset_of!(FILE_RENAME_INFORMATION, FileName) == 12
);
/// Room for the 64-bit header and the longest NT path, 32767 UTF-16 units.
const RENAME64_WORDS: usize = (RENAME64_NAME + 2 * 32767).div_ceil(8);

/// SYSTEM_BASIC_INFORMATION in the 64-bit layout, as 64-bit words: 24 reserved bytes,
/// four reserved pointers, then the processor count in the first byte of a padded
/// word. windows-sys gives only the native type; the assert ties the field order and
/// sizes to it.
const BASIC64_WORDS: usize = 8;
const BASIC64_RESERVED_POINTERS: usize = 3;
const BASIC64_PROCESSORS: usize = 7;
const _: () = assert!(
    offset_of!(SYSTEM_BASIC_INFORMATION, Reserved2) == 24
        && offset_of!(SYSTEM_BASIC_INFORMATION, NumberOfProcessors) == 40
        && size_of::<SYSTEM_BASIC_INFORMATION>() == 44
);
/// Most processors a 32-bit process sees: one per bit of its affinity mask.
const MAX_PROCESSORS32: u8 = 32;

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
    memory: MEMORY_BASIC_INFORMATION64,
    basic: [u64; BASIC64_WORDS],
}

/// Copy `len` bytes through Bathyal, which fails with STATUS_ACCESS_VIOLATION on a
/// bad range instead of faulting here. Every access to the caller's memory goes
/// through this, so a bad pointer fails the call as on Windows (ADR-020).
fn copy(dst: usize, src: usize, len: usize) -> Result<(), NTSTATUS> {
    let args = [dst as u64, src as u64, len as u64];
    // SAFETY: three value arguments in the 64-bit ABI.
    match unsafe { trap(abi::NT_BATHYAL_COPY_MEMORY, args.as_ptr()) } {
        s if s < 0 => Err(s),
        _ => Ok(()),
    }
}

/// Read a `T` from the caller's memory.
fn get<T: Copy>(p: usize) -> Result<T, NTSTATUS> {
    let mut value = MaybeUninit::<T>::uninit();
    copy(value.as_mut_ptr() as usize, p, size_of::<T>())?;
    // SAFETY: all bytes were copied, and T is plain data.
    Ok(unsafe { value.assume_init() })
}

/// Write a `T` to the caller's memory.
fn put<T: Copy>(p: usize, value: T) -> Result<(), NTSTATUS> {
    copy(p, &value as *const T as usize, size_of::<T>())
}

fn widen_string(s: &UNICODE_STRING) -> STRING64 {
    STRING64 { Length: s.Length, MaximumLength: s.MaximumLength, Buffer: s.Buffer as usize as u64 }
}

fn sign_extend(v: u32) -> u64 {
    v as i32 as i64 as u64
}

/// The far pointer to the host's 64-bit system call stub (nt/src/wow64_stub.rs):
/// its 32-bit offset in the low half, the 64-bit code selector above it, as
/// `call fword ptr` reads them.
static SYSCALL_STUB: AtomicU64 = AtomicU64::new(0);
/// The same for the clock stub.
static CLOCK_STUB: AtomicU64 = AtomicU64::new(0);

/// The 64-bit user code selector the stubs run under.
const CS64: u64 = 0x33;

/// Record where the stubs are. Called once at process start, before any NT call.
pub fn set_stubs(syscall: u64, clock: u64) {
    let far = |address: u64| (CS64 << 32) | (address & 0xffff_ffff);
    SYSCALL_STUB.store(far(syscall), Ordering::Release);
    CLOCK_STUB.store(far(clock), Ordering::Release);
}

/// Call the 64-bit clock function whose address `function` holds, through its stub.
///
/// # Safety
/// `*function` must be the address of a `Platform::guest_clock` function.
pub unsafe fn read_clock(clock: u32, function: *const u64) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: caller contract. The stub far-returns with the result in edx:eax. The
    // function follows the Windows x64 convention, so of what 32-bit code can see it
    // changes only registers the C convention lets a call change. It uses the stack
    // below esp.
    unsafe {
        core::arch::asm!(
            "call fword ptr [{stub}]",
            stub = in(reg) CLOCK_STUB.as_ptr(),
            inlateout("eax") clock => low,
            inlateout("edx") function => high,
            clobber_abi("C"),
        )
    };
    u64::from(high) << 32 | u64::from(low)
}

/// Make an NT call with a call number and its 64-bit arguments, through the stub.
///
/// # Safety
/// `args` must hold the call's arguments in Bathyal's 64-bit ABI, MAX_ARGS of them.
unsafe fn trap(number: u32, args: *const u64) -> NTSTATUS {
    let status: i32;
    // SAFETY: caller contract. The stub runs the call in 64-bit mode and far-returns
    // with the status in eax; `syscall` clobbers ecx, and the stub reuses edx. It
    // uses the stack below esp.
    unsafe {
        core::arch::asm!(
            "call fword ptr [{stub}]",
            stub = in(reg) SYSCALL_STUB.as_ptr(),
            inlateout("eax") number as i32 => status,
            inlateout("edx") args => _,
            lateout("ecx") _,
        )
    };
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
                s.pointer_sized[i] = u64::from(match get::<u32>(p) {
                    Ok(v) => v,
                    Err(e) => return e,
                });
                &s.pointer_sized[i] as *const u64 as u64
            }
            kind::IO_STATUS => &s.io_status as *const IO_STATUS_BLOCK64 as u64,
            kind::OBJECT_ATTRIBUTES => {
                // The caller's OBJECT_ATTRIBUTES, in its native 32-bit layout.
                let oa = match get::<OBJECT_ATTRIBUTES>(p) {
                    Ok(oa) => oa,
                    Err(e) => return e,
                };
                let mut name = 0;
                if !oa.ObjectName.is_null() {
                    s.object_name = match get::<UNICODE_STRING>(oa.ObjectName as usize) {
                        Ok(u) => widen_string(&u),
                        Err(e) => return e,
                    };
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
                s.unicode = match get::<UNICODE_STRING>(p) {
                    Ok(u) => widen_string(&u),
                    Err(e) => return e,
                };
                &s.unicode as *const STRING64 as u64
            }
            kind::HANDLE_ARRAY => {
                let n = (args[0] as usize).min(MAX_HANDLES);
                let mut narrow = [0u32; MAX_HANDLES];
                if let Err(e) = copy(narrow.as_mut_ptr() as usize, p, 4 * n) {
                    return e;
                }
                for (wide, &h) in s.handles.iter_mut().zip(&narrow[..n]) {
                    *wide = sign_extend(h);
                }
                s.handles.as_ptr() as u64
            }
            _ => u64::from(a),
        };
    }
    // Buffers whose conversion depends on neighbouring arguments. The rename buffer
    // is large and only its header and name are written, so it is not zeroed.
    let mut rename = MaybeUninit::<[u64; RENAME64_WORDS]>::uninit();
    for (i, &k) in kinds.iter().enumerate() {
        let p = args[i] as usize;
        // Before the null check: asking for the size with a null buffer is valid.
        if k == kind::SYSTEM_INFO {
            if args[i - 1] != SystemBasicInformation as u32 {
                return not_implemented("NtQuerySystemInformation class (WoW64)");
            }
            if p != 0 {
                s.args[i] = s.basic.as_ptr() as u64;
            }
            // NT takes only the exact length. A caller's wrong length must stay
            // wrong, even when it is the 64-bit size.
            let exact = args[i + 1] as usize == size_of::<SYSTEM_BASIC_INFORMATION>();
            s.args[i + 1] = if exact { size_of_val(&s.basic) as u64 } else { 0 };
        }
        if p == 0 {
            continue;
        }
        match k {
            kind::MEMORY_INFO => {
                if args[i - 1] != 0 {
                    return not_implemented("NtQueryVirtualMemory information class (WoW64)");
                }
                s.args[i] = &s.memory as *const MEMORY_BASIC_INFORMATION64 as u64;
                if args[i + 1] as usize >= size_of::<MEMORY_BASIC_INFORMATION32>() {
                    s.args[i + 1] = size_of::<MEMORY_BASIC_INFORMATION64>() as u64;
                }
            }
            kind::SET_FILE_INFO if matches!(args[i + 2], FILE_RENAME_INFORMATION_CLASS | FILE_LINK_INFORMATION_CLASS) => {
                let length = args[i + 1] as usize;
                let header = offset_of!(FILE_RENAME_INFORMATION, FileName);
                if length < header {
                    continue;
                }
                // The caller's buffer of `length` bytes, at least the header.
                let info = match get::<FILE_RENAME_INFORMATION>(p) {
                    Ok(info) => info,
                    Err(e) => return e,
                };
                // SAFETY: the union's members are all the same u32 flags word.
                let (flags, root, name_bytes) = (unsafe { info.Anonymous.Flags }, info.RootDirectory as usize as u32, info.FileNameLength as usize);
                let name_bytes = name_bytes.min(length - header);
                if RENAME64_NAME + name_bytes > 8 * RENAME64_WORDS {
                    return not_implemented("a WoW64 file name longer than NT allows");
                }
                let buf = rename.as_mut_ptr().cast::<u8>();
                // SAFETY: `buf` has room for the header and the name (checked above).
                unsafe {
                    buf.cast::<u64>().write(u64::from(flags));
                    buf.add(RENAME64_ROOT).cast::<u64>().write(sign_extend(root));
                    buf.add(RENAME64_LENGTH).cast::<u32>().write(name_bytes as u32);
                }
                // SAFETY: as above; the name is in the caller's buffer.
                if let Err(e) = copy(unsafe { buf.add(RENAME64_NAME) } as usize, p + header, name_bytes) {
                    return e;
                }
                s.args[i] = buf as u64;
                s.args[i + 1] = (RENAME64_NAME + name_bytes) as u64;
            }
            _ => {}
        }
    }
    // SAFETY: the arguments are in the 64-bit ABI.
    let status = unsafe { trap(number, s.args.as_ptr()) };
    // Copy results back; a caller pointer that cannot take them fails the call.
    let mut failure = None;
    for (i, (&k, &a)) in kinds.iter().zip(args).enumerate() {
        let p = a as usize;
        // NT wrote the 64-bit size as the returned length, for a null buffer too.
        if k == kind::SYSTEM_INFO && args[i + 2] != 0 && matches!(status, STATUS_SUCCESS | STATUS_INFO_LENGTH_MISMATCH) {
            failure = failure.or(put(args[i + 2] as usize, size_of::<SYSTEM_BASIC_INFORMATION>() as u32).err());
        }
        if p == 0 {
            continue;
        }
        match k {
            // Bathyal keeps 32-bit processes below 4 GB, so the result fits.
            kind::POINTER_SIZED => failure = failure.or(put(p, s.pointer_sized[i] as u32).err()),
            kind::MEMORY_INFO if status >= 0 && args[i + 1] as usize >= size_of::<MEMORY_BASIC_INFORMATION32>() => {
                let m = &s.memory;
                let narrow = MEMORY_BASIC_INFORMATION32 {
                    BaseAddress: m.BaseAddress as u32,
                    AllocationBase: m.AllocationBase as u32,
                    AllocationProtect: m.AllocationProtect,
                    RegionSize: m.RegionSize as u32,
                    State: m.State,
                    Protect: m.Protect,
                    Type: m.Type,
                };
                failure = failure.or(put(p, narrow).err());
                // The returned length, copied back after this, is the 32-bit size.
                if kinds.get(i + 2) == Some(&kind::POINTER_SIZED) && s.pointer_sized[i + 2] != 0 {
                    s.pointer_sized[i + 2] = size_of::<MEMORY_BASIC_INFORMATION32>() as u64;
                }
            }
            kind::SYSTEM_INFO if status >= 0 => {
                let b = &s.basic;
                // SAFETY: plain data; all-zero is valid.
                let mut narrow: SYSTEM_BASIC_INFORMATION = unsafe { zeroed() };
                for (bytes, word) in narrow.Reserved1.as_chunks_mut::<8>().0.iter_mut().zip(b) {
                    *bytes = word.to_le_bytes();
                }
                for (pointer, word) in narrow.Reserved2.iter_mut().zip(&b[BASIC64_RESERVED_POINTERS..]) {
                    *pointer = *word as usize as *mut c_void;
                }
                narrow.NumberOfProcessors = (b[BASIC64_PROCESSORS] as u8).min(MAX_PROCESSORS32) as _;
                // NT succeeds only for the exact length, so the buffer holds this.
                failure = failure.or(put(p, narrow).err());
            }
            kind::IO_STATUS => {
                // SAFETY: the union's status member is what Bathyal writes.
                let status = unsafe { s.io_status.Anonymous.Status };
                // The caller's IO_STATUS_BLOCK, in its 32-bit layout.
                let mut io: IO_STATUS_BLOCK = unsafe { zeroed() };
                io.Anonymous.Status = status;
                io.Information = s.io_status.Information as usize;
                failure = failure.or(put(p, io).err());
            }
            _ => {}
        }
    }
    failure.unwrap_or(status)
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
    NtQueryVirtualMemory = abi::NT_QUERY_VIRTUAL_MEMORY, [HANDLE, VALUE, VALUE, MEMORY_INFO, VALUE, POINTER_SIZED];
    // nt reads a 32-bit process's CONTEXT and EXCEPTION_RECORD in their x86 layouts.
    NtContinue = abi::NT_CONTINUE, [VALUE, VALUE];
    NtRaiseException = abi::NT_RAISE_EXCEPTION, [VALUE, VALUE, VALUE];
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
    NtSetInformationFile = abi::NT_SET_INFORMATION_FILE, [HANDLE, IO_STATUS, SET_FILE_INFO, VALUE, VALUE];
    NtQueryDirectoryFile = abi::NT_QUERY_DIRECTORY_FILE, [HANDLE, HANDLE, VALUE, VALUE, IO_STATUS, VALUE, VALUE, VALUE, VALUE, UNICODE_STRING, VALUE];
    NtDeleteFile = abi::NT_DELETE_FILE, [OBJECT_ATTRIBUTES];
    NtQuerySystemTime = abi::NT_QUERY_SYSTEM_TIME, [VALUE];
    NtQueryPerformanceCounter = abi::NT_QUERY_PERFORMANCE_COUNTER, [VALUE, VALUE];
    NtQuerySystemInformation = abi::NT_QUERY_SYSTEM_INFORMATION, [VALUE, SYSTEM_INFO, VALUE, VALUE];
    NtFlushBuffersFile = abi::NT_FLUSH_BUFFERS_FILE, [HANDLE, IO_STATUS];
    NtLockFile = abi::NT_LOCK_FILE, [HANDLE, HANDLE, VALUE, VALUE, IO_STATUS, VALUE, VALUE, VALUE, VALUE, VALUE];
    NtUnlockFile = abi::NT_UNLOCK_FILE, [HANDLE, IO_STATUS, VALUE, VALUE, VALUE];
    NtQueryVolumeInformationFile = abi::NT_QUERY_VOLUME_INFORMATION_FILE, [HANDLE, IO_STATUS, VALUE, VALUE, VALUE];
    // ProcessTimes only, whose structure is the same at both sizes.
    NtQueryInformationProcess = abi::NT_QUERY_INFORMATION_PROCESS, [HANDLE, VALUE, VALUE, VALUE, VALUE];
    BathyalCreateThread = abi::NT_BATHYAL_CREATE_THREAD, [VALUE, VALUE, VALUE, VALUE, VALUE, POINTER_SIZED, VALUE];
    BathyalWaitOnAddress = abi::NT_BATHYAL_WAIT_ON_ADDRESS, [VALUE, VALUE, VALUE];
    BathyalWakeAddress = abi::NT_BATHYAL_WAKE_ADDRESS, [VALUE, VALUE];
    BathyalNotImplemented = abi::NT_BATHYAL_NOT_IMPLEMENTED, [VALUE, VALUE];
    BathyalQueryTimeZone = abi::NT_BATHYAL_QUERY_TIME_ZONE, [VALUE];
    // The display calls take values and pointers to 32-bit fields only.
    BathyalWindowShow = abi::NT_BATHYAL_WINDOW_SHOW, [VALUE, VALUE, VALUE];
    BathyalWindowPresent = abi::NT_BATHYAL_WINDOW_PRESENT, [VALUE, VALUE, VALUE, VALUE, VALUE];
    BathyalWindowDestroy = abi::NT_BATHYAL_WINDOW_DESTROY, [VALUE];
    BathyalInputPoll = abi::NT_BATHYAL_INPUT_POLL, [VALUE];
}

/// Report STATUS_NOT_IMPLEMENTED for `what`, through the host's log.
pub fn not_implemented(what: &str) -> NTSTATUS {
    let mut args = [0u64; MAX_ARGS];
    args[..2].copy_from_slice(&[what.as_ptr() as usize as u64, what.len() as u64]);
    // SAFETY: BathyalNotImplemented takes a string pointer and length.
    let _ = unsafe { trap(abi::NT_BATHYAL_NOT_IMPLEMENTED, args.as_ptr()) };
    STATUS_NOT_IMPLEMENTED
}
