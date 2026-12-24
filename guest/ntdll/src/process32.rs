// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! The 32-bit PEB and process parameters of a 32-bit process.
//!
//! Original. Under WoW64 the host builds the 64-bit PEB; the 32-bit one is built
//! here from the facts the host passes in `abi::ProcessInfo`, so its layout comes
//! from windows-sys' native x86 types rather than a hand-written copy on the host
//! (`docs/wow64.md`). Both live in ntdll's own data, which lies below 2 GB.

use core::ptr::addr_of_mut;

use windows_sys::Win32::Foundation::{HANDLE, UNICODE_STRING};
use windows_sys::Win32::System::Threading::{PEB, RTL_USER_PROCESS_PARAMETERS, TEB};

use crate::abi;

static mut PEB32: PEB = unsafe { core::mem::zeroed() };
static mut PARAMS32: abi::ProcessParameters<RTL_USER_PROCESS_PARAMETERS> = unsafe { core::mem::zeroed() };

fn string(s: [u64; 2]) -> UNICODE_STRING {
    let length = s[1] as u16;
    UNICODE_STRING { Length: length, MaximumLength: length + 2, Buffer: s[0] as usize as *mut u16 }
}

/// The 32-bit PEB, for new threads' TEBs.
pub fn peb() -> *mut PEB {
    addr_of_mut!(PEB32)
}

/// Record the 64-bit stubs, build the PEB and process parameters and point this
/// thread's TEB at the PEB.
///
/// # Safety
/// `block` must be the start block Bathyal built for this 32-bit process. Runs once,
/// on the first thread, before any other guest code.
pub unsafe fn build_peb(block: *const abi::StartBlock32) {
    // SAFETY: caller contract; nothing else touches the statics yet.
    unsafe {
        let info = &(*block).process;
        crate::wow64::set_stubs(info.syscall_stub, info.clock_stub);
        (*addr_of_mut!(PARAMS32)).environment = info.environment as usize as *mut u16;
        let params = &mut (*addr_of_mut!(PARAMS32)).documented;
        for (i, &h) in info.std_handles.iter().enumerate() {
            params.Reserved2[abi::PARAMS_STD_HANDLE_SLOT + i] = h as usize as HANDLE;
        }
        params.ImagePathName = string(info.image_path);
        params.CommandLine = string(info.command_line);
        // CurrentDirectory.DosPath: a UNICODE_STRING over two pointer slots.
        let dos_path = (&raw mut params.Reserved2[abi::PARAMS_CURRENT_DIRECTORY_SLOT]).cast::<UNICODE_STRING>();
        dos_path.write(string(info.current_directory));
        (*peb()).ProcessParameters = params;
        (*peb()).Reserved3[abi::PEB_IMAGE_BASE_SLOT] = info.image_base as usize as *mut _;
        (*(crate::rt::teb() as *mut TEB)).ProcessEnvironmentBlock = peb();
    }
}
