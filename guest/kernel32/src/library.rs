// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Loading libraries and finding their functions while the program runs.
//!
//! Original, from the Win32 documentation and the documented PE export directory.
//! Only kernel32 itself can be loaded: no list of the other modules is kept after
//! process start, and nt cannot load one later.

use core::ffi::{c_void, CStr};
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{ERROR_MOD_NOT_FOUND, ERROR_PROC_NOT_FOUND, FALSE, HMODULE};
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_DIRECTORY_ENTRY_EXPORT;
#[cfg(target_arch = "x86")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS32 as IMAGE_NT_HEADERS;
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS64 as IMAGE_NT_HEADERS;
use windows_sys::Win32::System::SystemServices::{IMAGE_DOS_HEADER, IMAGE_EXPORT_DIRECTORY};

use crate::{not_implemented, set_last_error};

unsafe extern "C" {
    /// The linker's name for this DLL's first byte.
    static __ImageBase: u8;
}

fn kernel32() -> HMODULE {
    (&raw const __ImageBase).cast_mut().cast()
}

/// kernel32's own load address for its file name, in any case and with or without
/// `.dll`. Nothing is counted: Bathyal never unloads a module.
///
/// # Safety
/// `name` must be null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LoadLibraryA(name: *const u8) -> HMODULE {
    // SAFETY: caller contract.
    let name = if name.is_null() { &[] } else { unsafe { CStr::from_ptr(name.cast()) }.to_bytes() };
    if name.eq_ignore_ascii_case(b"kernel32.dll") || name.eq_ignore_ascii_case(b"kernel32") {
        return kernel32();
    }
    not_implemented("kernel32.LoadLibraryA");
    set_last_error(ERROR_MOD_NOT_FOUND);
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "system" fn LoadLibraryW(_name: *const u16) -> HMODULE {
    not_implemented("kernel32.LoadLibraryW");
    set_last_error(ERROR_MOD_NOT_FOUND);
    ptr::null_mut()
}

// An HMODULE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn FreeLibrary(_module: HMODULE) -> BOOL {
    not_implemented("kernel32.FreeLibrary");
    FALSE
}

/// The address of the function kernel32 exports as `name`. Err is what to log.
fn export(name: &CStr) -> Result<*const c_void, &'static str> {
    let base = kernel32().cast::<u8>().cast_const();
    // SAFETY: this DLL's own headers and export directory, as its linker wrote them,
    // stay mapped and readable while the process runs.
    unsafe {
        let headers = &*base.add((*base.cast::<IMAGE_DOS_HEADER>()).e_lfanew as usize).cast::<IMAGE_NT_HEADERS>();
        let entry = headers.OptionalHeader.DataDirectory[usize::from(IMAGE_DIRECTORY_ENTRY_EXPORT)];
        let directory = &*base.add(entry.VirtualAddress as usize).cast::<IMAGE_EXPORT_DIRECTORY>();
        let names = base.add(directory.AddressOfNames as usize).cast::<u32>();
        let ordinals = base.add(directory.AddressOfNameOrdinals as usize).cast::<u16>();
        let functions = base.add(directory.AddressOfFunctions as usize).cast::<u32>();
        let found = (0..directory.NumberOfNames as usize).find(|&i| CStr::from_ptr(base.add(*names.add(i) as usize).cast()) == name);
        let Some(i) = found else { return Err("kernel32.GetProcAddress of a function kernel32 lacks") };
        let address = *functions.add(usize::from(*ordinals.add(i)));
        // An address inside the export directory names a function of another DLL.
        if (entry.VirtualAddress..entry.VirtualAddress + entry.Size).contains(&address) {
            return Err("kernel32.GetProcAddress of a forwarded function");
        }
        Ok(base.add(address as usize).cast())
    }
}

/// kernel32's functions by name only. One that is missing is logged, because Windows
/// may have it.
///
/// # Safety
/// `name` must be an ordinal below 0x10000 or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetProcAddress(module: HMODULE, name: *const u8) -> *const c_void {
    let found = if module != kernel32() {
        Err("kernel32.GetProcAddress of another module")
    } else if name.addr() < 0x10000 {
        Err("kernel32.GetProcAddress by ordinal")
    } else {
        // SAFETY: caller contract; not an ordinal.
        export(unsafe { CStr::from_ptr(name.cast()) })
    };
    found.unwrap_or_else(|what| {
        not_implemented(what);
        set_last_error(ERROR_PROC_NOT_FOUND);
        ptr::null()
    })
}
