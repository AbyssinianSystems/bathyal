// SPDX-License-Identifier: GPL-3.0-or-later
//! Process start: load the executable, build the PEB, process parameters, TEB and
//! stack, then hand the thread to the guest.

use alloc::boxed::Box;
use core::convert::Infallible;
use core::fmt;
use core::mem::size_of;

use platform::{GuestEntry, Platform, Protection, StdStream};
use windows_sys::Win32::System::Kernel::NT_TIB;
use windows_sys::Win32::System::Threading::{PEB, RTL_USER_PROCESS_PARAMETERS, TEB};

use crate::abi;
use crate::handles::{Handles, Object};
use crate::loader::{align_up, ImageSource, LoadError, Loader};
use crate::syscalls::Nt;

/// Size of the main thread's stack. Windows defaults to the image's
/// `SizeOfStackReserve`; M2 honors it along with commit and guard pages.
const STACK_SIZE: usize = 1024 * 1024;

#[derive(Debug)]
pub enum StartError {
    Load(LoadError),
    Map(platform::Error),
}

impl StartError {
    /// The NTSTATUS Windows would report for this failure.
    pub fn status(&self) -> u32 {
        use windows_sys::Win32::Foundation::*;
        let s = match self {
            Self::Load(LoadError::BadImage(..)) => STATUS_INVALID_IMAGE_FORMAT,
            Self::Load(LoadError::DllNotFound(_)) => STATUS_DLL_NOT_FOUND,
            Self::Load(LoadError::EntryPointNotFound { .. }) => STATUS_ENTRYPOINT_NOT_FOUND,
            Self::Load(LoadError::Unsupported(_)) => STATUS_NOT_IMPLEMENTED,
            Self::Load(LoadError::Map(..)) | Self::Map(_) => STATUS_NO_MEMORY,
        };
        s as u32
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(e) => e.fmt(f),
            Self::Map(e) => write!(f, "cannot map process memory: {e}"),
        }
    }
}

/// Load `exe` and run it on the current thread. Returns only on failure, before any
/// guest code has run.
pub fn start<P: Platform>(platform: &'static P, exe_name: &str, exe: &[u8], source: &dyn ImageSource) -> Result<Infallible, StartError> {
    let mut loader = Loader::new(platform, source);
    let exe_index = loader.load_exe(exe_name, exe).map_err(StartError::Load)?;
    let exe_module = &loader.modules[exe_index];
    // M1: DLL entry points are not called. Bathyal's own DLLs need no initialization;
    // third-party DLLs arrive in M2 along with the loader lock and DllMain.
    let entry = exe_module.entry as u64;

    let mut handles = Handles::default();
    let std_handles = [
        handles.insert(Object::Std(StdStream::Input)),
        handles.insert(Object::Std(StdStream::Output)),
        handles.insert(Object::Std(StdStream::Error)),
    ];

    let page = platform.page_size();
    let map = |len: usize, prot| platform.map(None, align_up(len, page), prot).map_err(StartError::Map);

    // Process parameters: only the standard handles for now.
    let params = map(size_of::<RTL_USER_PROCESS_PARAMETERS>(), Protection::ReadWrite)?.cast::<RTL_USER_PROCESS_PARAMETERS>();
    // SAFETY: fresh zeroed mapping large enough for the struct.
    unsafe {
        for (i, h) in std_handles.iter().enumerate() {
            (*params).Reserved2[abi::PARAMS_STD_HANDLE_SLOT + i] = *h as *mut _;
        }
    }

    let peb = map(size_of::<PEB>(), Protection::ReadWrite)?.cast::<PEB>();
    // SAFETY: fresh zeroed mapping large enough for the struct.
    unsafe { (*peb).ProcessParameters = params };

    // Stack, with one inaccessible page below it.
    let stack_bottom = map(STACK_SIZE + page, Protection::ReadWrite)? as usize;
    platform.protect(stack_bottom as *mut u8, page, Protection::NoAccess).map_err(StartError::Map)?;
    let stack_limit = stack_bottom + page;
    let stack_base = stack_bottom + page + STACK_SIZE;

    let teb = map(size_of::<TEB>(), Protection::ReadWrite)?.cast::<TEB>();
    // SAFETY: fresh zeroed mapping; NT_TIB is the first member of the TEB.
    unsafe {
        let tib = teb.cast::<NT_TIB>();
        (*tib).StackBase = stack_base as *mut _;
        (*tib).StackLimit = stack_limit as *mut _;
        (*tib).Self_ = tib;
        (*teb).ProcessEnvironmentBlock = peb;
    }

    // Enter as if called: rsp is 16-byte aligned minus 8, with a zero return address
    // and the caller's 32-byte shadow space above it.
    let rsp = ((stack_base - 0x40) & !0xf) - 8;
    // SAFETY: inside the stack mapped above.
    unsafe { *(rsp as *mut u64) = 0 };

    let nt: &'static mut Nt<P> = Box::leak(Box::new(Nt::new(platform, handles)));
    platform.run_guest(GuestEntry { entry, stack_pointer: rsp as u64, teb: teb as u64, arg0: peb as u64 }, nt)
}
