// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Process and system queries, error modes, console control and the debugger and
//! library functions programs import but Bathyal does not support yet.
//!
//! Original, from the Win32 documentation. GetSystemInfo reports the x64 values
//! Windows documents for every system (4 KiB pages, 64 KiB allocation granularity,
//! the user address range) and the processor count from NtQuerySystemInformation.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{ERROR_INVALID_HANDLE, ERROR_MOD_NOT_FOUND, FALSE, HANDLE, HMODULE, NTSTATUS, TRUE};
use windows_sys::Win32::System::Console::{CONSOLE_SCREEN_BUFFER_INFO, PHANDLER_ROUTINE};
#[cfg(target_arch = "x86")]
use windows_sys::Win32::System::{SystemInformation::PROCESSOR_ARCHITECTURE_INTEL, SystemServices::PROCESSOR_INTEL_PENTIUM};
use windows_sys::Win32::System::LibraryLoader::GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS;
use windows_sys::Win32::System::SystemInformation::{PROCESSOR_ARCHITECTURE_AMD64, SYSTEM_INFO};
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_BASIC_INFORMATION;

use crate::{abi, not_implemented, set_last_error, teb};

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: i32, info: *mut c_void, length: u32, returned: *mut u32) -> NTSTATUS;
}

const PROCESSOR_INTEL_AMD64: u32 = 8664;

/// The highest user address: 2 GB less 64 KB for a 32-bit process without
/// /LARGEADDRESSAWARE, as Bathyal gives it.
#[cfg(target_arch = "x86_64")]
const HIGHEST_ADDRESS: usize = 0x7FFF_FFFE_FFFF;
#[cfg(target_arch = "x86")]
const HIGHEST_ADDRESS: usize = 0x7FFE_FFFF;
/// What GetNativeSystemInfo reports instead: a 32-bit process is told 4 GB less
/// 64 KB, the most a large-address-aware one could have on x64.
#[cfg(target_arch = "x86_64")]
const NATIVE_HIGHEST_ADDRESS: usize = HIGHEST_ADDRESS;
#[cfg(target_arch = "x86")]
const NATIVE_HIGHEST_ADDRESS: usize = 0xFFFE_FFFF;

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentProcess() -> HANDLE {
    -1isize as HANDLE
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCurrentProcessId() -> u32 {
    // SAFETY: the TEB is mapped and owned by this thread.
    unsafe { (*teb()).Reserved1[abi::TEB_CLIENT_ID_SLOT] as usize as u32 }
}

/// The processor count from NT, or 1 if the query fails, at most one per bit of the
/// processor mask. NT's field is a signed byte.
fn processor_count() -> u32 {
    // SAFETY: all-zero is valid; NT fills NumberOfProcessors.
    let mut basic: SYSTEM_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
    // SAFETY: valid buffer of the size given.
    let status = unsafe { NtQuerySystemInformation(0, (&mut basic as *mut SYSTEM_BASIC_INFORMATION).cast(), size_of::<SYSTEM_BASIC_INFORMATION>() as u32, ptr::null_mut()) };
    if status < 0 { 1 } else { (basic.NumberOfProcessors.max(1) as u32).min(usize::BITS) }
}

/// The fields GetSystemInfo and GetNativeSystemInfo share.
fn system_info(architecture: u16, processor_type: u32, highest_address: usize) -> SYSTEM_INFO {
    let processors = processor_count();
    // SAFETY: all-zero is a valid SYSTEM_INFO.
    let mut i: SYSTEM_INFO = unsafe { core::mem::zeroed() };
    i.Anonymous.Anonymous.wProcessorArchitecture = architecture;
    i.dwProcessorType = processor_type;
    i.dwPageSize = 0x1000;
    i.lpMinimumApplicationAddress = 0x10000 as *mut c_void;
    i.lpMaximumApplicationAddress = highest_address as *mut c_void;
    // One bit per processor. `processors` is 1 to usize::BITS, so the shift is in range.
    i.dwActiveProcessorMask = usize::MAX >> (usize::BITS - processors);
    i.dwNumberOfProcessors = processors;
    i.dwAllocationGranularity = 0x10000;
    i
}

/// A 32-bit process sees an x86 machine, as under WoW64 on Windows.
///
/// # Safety
/// `info` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetSystemInfo(info: *mut SYSTEM_INFO) {
    #[cfg(target_arch = "x86_64")]
    let i = system_info(PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_INTEL_AMD64, HIGHEST_ADDRESS);
    #[cfg(target_arch = "x86")]
    let i = system_info(PROCESSOR_ARCHITECTURE_INTEL, PROCESSOR_INTEL_PENTIUM, HIGHEST_ADDRESS);
    // SAFETY: caller contract.
    unsafe { info.write(i) };
}

/// The machine itself: x64, for a 32-bit process too.
///
/// # Safety
/// `info` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetNativeSystemInfo(info: *mut SYSTEM_INFO) {
    // SAFETY: caller contract.
    unsafe { info.write(system_info(PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_INTEL_AMD64, NATIVE_HIGHEST_ADDRESS)) };
}

static ERROR_MODE: AtomicU32 = AtomicU32::new(0);

/// Kept and returned; Bathyal shows no error dialogs whatever the mode.
#[unsafe(no_mangle)]
pub extern "system" fn SetErrorMode(mode: u32) -> u32 {
    ERROR_MODE.swap(mode, Ordering::Relaxed)
}

/// Accepted, but Bathyal never delivers console control events (Ctrl+C) yet.
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleCtrlHandler(_handler: PHANDLER_ROUTINE, _add: BOOL) -> BOOL {
    TRUE
}

/// Not a console screen buffer: Windows fails redirected handles with
/// ERROR_INVALID_HANDLE. Real consoles have no screen buffer in Bathyal yet.
///
/// # Safety
/// `info` must be writable.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetConsoleScreenBufferInfo(console: HANDLE, _info: *mut CONSOLE_SCREEN_BUFFER_INFO) -> BOOL {
    if is_console(console) {
        not_implemented("kernel32.GetConsoleScreenBufferInfo on a console");
    }
    FALSE
}

/// Whether `handle` is a console. If not, the last error is the one Windows gives a
/// redirected handle.
fn is_console(handle: HANDLE) -> bool {
    let console = crate::files::GetFileType(handle) == windows_sys::Win32::Storage::FileSystem::FILE_TYPE_CHAR;
    if !console {
        set_last_error(ERROR_INVALID_HANDLE);
    }
    console
}

/// Fails for a file or pipe, as on Windows. Real consoles have no modes in Bathyal yet.
///
/// # Safety
/// `mode` must be writable.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetConsoleMode(console: HANDLE, _mode: *mut u32) -> BOOL {
    if is_console(console) {
        not_implemented("kernel32.GetConsoleMode on a console");
    }
    FALSE
}

/// As GetConsoleMode.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn SetConsoleMode(console: HANDLE, _mode: u32) -> BOOL {
    if is_console(console) {
        not_implemented("kernel32.SetConsoleMode on a console");
    }
    FALSE
}

#[unsafe(no_mangle)]
pub extern "system" fn DebugBreak() {
    // SAFETY: raises a breakpoint exception, as documented.
    unsafe { core::arch::asm!("int3") };
}

/// Without a debugger attached, as under Bathyal, Windows does nothing.
#[unsafe(no_mangle)]
pub extern "system" fn OutputDebugStringA(_text: *const u8) {}

#[unsafe(no_mangle)]
pub extern "system" fn FormatMessageW(_flags: u32, _source: *const c_void, _id: u32, _language: u32, _buffer: *mut u16, _size: u32, _args: *const c_void) -> u32 {
    not_implemented("kernel32.FormatMessageW");
    0
}

/// The executable's load address from the PEB, for GetModuleHandle(NULL).
pub fn image_base() -> HMODULE {
    // SAFETY: Bathyal builds the TEB and PEB before guest code runs.
    unsafe { (*(*teb()).ProcessEnvironmentBlock).Reserved3[abi::PEB_IMAGE_BASE_SLOT] }
}

/// NULL gives the executable's load address. A named module is not implemented: no
/// module list is kept after process start. It reports ERROR_MOD_NOT_FOUND, which is
/// the right answer for a DLL that is not loaded, as MinGW's i686 startup code asks
/// about libgcc_s_dw2-1.dll.
#[unsafe(no_mangle)]
pub extern "system" fn GetModuleHandleA(name: *const u8) -> HMODULE {
    if name.is_null() {
        return image_base();
    }
    not_implemented("kernel32.GetModuleHandleA");
    set_last_error(ERROR_MOD_NOT_FOUND);
    ptr::null_mut()
}

/// As GetModuleHandleA.
#[unsafe(no_mangle)]
pub extern "system" fn GetModuleHandleW(name: *const u16) -> HMODULE {
    if name.is_null() {
        return image_base();
    }
    not_implemented("kernel32.GetModuleHandleW");
    set_last_error(ERROR_MOD_NOT_FOUND);
    ptr::null_mut()
}

/// NULL gives the executable's load address, as GetModuleHandleW. Nothing is counted:
/// Bathyal never unloads a module.
///
/// # Safety
/// `module` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut HMODULE) -> BOOL {
    let found = if flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS != 0 {
        not_implemented("kernel32.GetModuleHandleExW from an address");
        ptr::null_mut()
    } else if name.is_null() {
        image_base()
    } else {
        not_implemented("kernel32.GetModuleHandleExW");
        ptr::null_mut()
    };
    // SAFETY: caller contract.
    unsafe { *module = found };
    if found.is_null() {
        set_last_error(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    TRUE
}

/// Reports a missing DLL, which C runtimes that look for newer system functions
/// take as "not on this Windows".
#[unsafe(no_mangle)]
pub extern "system" fn LoadLibraryExW(_name: *const u16, _file: HANDLE, _flags: u32) -> HMODULE {
    not_implemented("kernel32.LoadLibraryExW");
    set_last_error(ERROR_MOD_NOT_FOUND);
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "system" fn LoadLibraryA(_name: *const u8) -> HMODULE {
    not_implemented("kernel32.LoadLibraryA");
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "system" fn LoadLibraryW(_name: *const u16) -> HMODULE {
    not_implemented("kernel32.LoadLibraryW");
    ptr::null_mut()
}

// An HMODULE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn FreeLibrary(_module: HMODULE) -> BOOL {
    not_implemented("kernel32.FreeLibrary");
    FALSE
}

// An HMODULE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn GetProcAddress(_module: HMODULE, _name: *const u8) -> *const c_void {
    not_implemented("kernel32.GetProcAddress");
    ptr::null()
}
