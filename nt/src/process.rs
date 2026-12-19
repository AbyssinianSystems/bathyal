// SPDX-License-Identifier: GPL-3.0-or-later
//! Process start: load the executable, build the PEB, process parameters, TEB and
//! stack, then hand the thread to the guest.

use alloc::boxed::Box;
use core::convert::Infallible;
use core::fmt;
use core::mem::size_of;

use platform::{GuestEntry, Platform, StdStream};
use windows_sys::Win32::Foundation::NTSTATUS;
use windows_sys::Win32::System::Kernel::NT_TIB;
use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::{PEB, RTL_USER_PROCESS_PARAMETERS, TEB};

use crate::abi;
use crate::handles::{Handles, Object};
use crate::loader::{align_up, ImageSource, LoadError, Loader};
use crate::syscalls::Nt;
use crate::vm::AddressSpace;

/// Bounds on the main thread's stack, which is sized from the executable's
/// `SizeOfStackReserve`. All of it but the lowest page is committed; the stack does
/// not grow on demand yet.
const MIN_STACK: usize = 64 * 1024;
const MAX_STACK: usize = 256 * 1024 * 1024;

/// Guest ntdll's process start routine (see `abi::StartBlock`).
const PROCESS_START: &str = "BathyalProcessStart";
/// Guest ntdll's exception dispatcher (see `exception`).
const EXCEPTION_DISPATCHER: &str = "BathyalExceptionDispatcher";

/// Process and main-thread ids. Windows ids are multiples of 4; the values are
/// otherwise arbitrary while Bathyal runs one process.
const PROCESS_ID: u64 = 0x100;
const MAIN_THREAD_ID: u64 = 0x104;

#[derive(Debug)]
pub enum StartError {
    Load(LoadError),
    /// Allocating process memory failed with this NTSTATUS.
    Memory(NTSTATUS),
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
            Self::Load(LoadError::Map(..)) => STATUS_NO_MEMORY,
            Self::Memory(s) => *s,
        };
        s as u32
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(e) => e.fmt(f),
            Self::Memory(s) => write!(f, "cannot allocate process memory: status {:#x}", *s as u32),
        }
    }
}

/// Load `exe` and run it on the current thread. Returns only on failure, before any
/// guest code has run.
pub fn start<P: Platform>(platform: &'static P, exe_name: &str, exe: &[u8], source: &dyn ImageSource) -> Result<Infallible, StartError> {
    let mut loader = Loader::new(platform, source);
    // Every process has ntdll, imported or not; it holds the process start routine.
    let ntdll = loader.load_system("ntdll.dll").map_err(StartError::Load)?;
    let exe_index = loader.load_exe(exe_name, exe).map_err(StartError::Load)?;
    let start_routine = loader.export_address(ntdll, PROCESS_START).map_err(StartError::Load)?;
    let dispatcher = loader.export_address(ntdll, EXCEPTION_DISPATCHER).map_err(StartError::Load)?;

    let mut handles = Handles::default();
    let std_handles = [
        handles.insert(Object::Std(StdStream::Input)),
        handles.insert(Object::Std(StdStream::Output)),
        handles.insert(Object::Std(StdStream::Error)),
    ];

    // Every image, then everything process start allocates, goes in the address space.
    let page = platform.page_size();
    let mut vm = AddressSpace::new(page);
    for m in &loader.modules {
        vm.add_image(m.base, m.size, m.page_protect.clone());
    }
    let allocate = |vm: &mut AddressSpace, addr: usize, len: usize, kind: u32| {
        vm.allocate(platform, addr, len, kind, PAGE_READWRITE).map(|(base, _)| base).map_err(StartError::Memory)
    };
    let map = |vm: &mut AddressSpace, len: usize| allocate(vm, 0, len, MEM_RESERVE | MEM_COMMIT).map(|base| base as *mut u8);

    // Process parameters: standard handles, image path and command line. Until the
    // C: drive prefix exists (M7) both are just the executable's file name, quoted
    // in the command line if it contains a space.
    let image_path: alloc::vec::Vec<u16> = exe_name.encode_utf16().collect();
    let mut command_line = alloc::vec::Vec::new();
    let quote = exe_name.contains(' ');
    if quote {
        command_line.push(u16::from(b'"'));
    }
    command_line.extend_from_slice(&image_path);
    if quote {
        command_line.push(u16::from(b'"'));
    }
    let params_size = size_of::<RTL_USER_PROCESS_PARAMETERS>();
    let strings_size = 2 * (image_path.len() + command_line.len() + 2);
    let params = map(&mut vm, params_size + strings_size)?.cast::<RTL_USER_PROCESS_PARAMETERS>();
    // SAFETY: fresh zeroed mapping with room for the struct and both strings, each
    // followed by a NUL (already zero).
    unsafe {
        for (i, h) in std_handles.iter().enumerate() {
            (*params).Reserved2[abi::PARAMS_STD_HANDLE_SLOT + i] = *h as *mut _;
        }
        let mut cursor = params.cast::<u8>().add(params_size).cast::<u16>();
        for (field, text) in [(&mut (*params).ImagePathName, &image_path), (&mut (*params).CommandLine, &command_line)] {
            core::ptr::copy_nonoverlapping(text.as_ptr(), cursor, text.len());
            field.Buffer = cursor;
            field.Length = (2 * text.len()) as u16;
            field.MaximumLength = field.Length + 2;
            cursor = cursor.add(text.len() + 1);
        }
    }

    let peb = map(&mut vm, size_of::<PEB>())?.cast::<PEB>();
    // SAFETY: fresh zeroed mapping large enough for the struct.
    unsafe { (*peb).ProcessParameters = params };

    // Stack: the reserve, committed except for its lowest page.
    let reserve = usize::try_from(loader.modules[exe_index].stack_reserve).unwrap_or(MAX_STACK);
    let stack_size = align_up(reserve.clamp(MIN_STACK, MAX_STACK), page);
    let stack_bottom = allocate(&mut vm, 0, stack_size + page, MEM_RESERVE)?;
    let stack_limit = stack_bottom + page;
    let stack_base = stack_bottom + page + stack_size;
    allocate(&mut vm, stack_limit, stack_size, MEM_COMMIT)?;

    let teb = map(&mut vm, size_of::<TEB>())?.cast::<TEB>();
    // SAFETY: fresh zeroed mapping; NT_TIB is the first member of the TEB.
    unsafe {
        let tib = teb.cast::<NT_TIB>();
        (*tib).StackBase = stack_base as *mut _;
        (*tib).StackLimit = stack_limit as *mut _;
        (*tib).Self_ = tib;
        (*teb).ProcessEnvironmentBlock = peb;
        (*teb).Reserved1[abi::TEB_CLIENT_ID_SLOT] = PROCESS_ID as *mut _;
        (*teb).Reserved1[abi::TEB_CLIENT_ID_SLOT + 1] = MAIN_THREAD_ID as *mut _;
    }

    // Implicit TLS: the executable gets index 0. DLLs with a TLS directory are not
    // supported yet (Windows supports them since Vista).
    let tls_pointer = map(&mut vm, 8)?.cast::<u64>();
    // SAFETY: fresh zeroed mappings sized for what is written.
    unsafe { (*teb).Reserved1[abi::TEB_TLS_POINTER_SLOT] = tls_pointer.cast() };
    for &i in &loader.init_order {
        let m = &loader.modules[i];
        let Some(tls) = &m.tls else { continue };
        if i != exe_index {
            platform.log(format_args!("{}: TLS directory in a DLL: STATUS_NOT_IMPLEMENTED", m.name));
            return Err(StartError::Load(LoadError::Unsupported(alloc::format!("TLS in DLL {}", m.name))));
        }
        let raw = tls.raw_end - tls.raw_start;
        let block = map(&mut vm, (raw + tls.zero_fill).max(1))?;
        // SAFETY: the template lies inside the mapped image (checked by the loader);
        // the block was just mapped with room for it and the zero fill.
        unsafe {
            core::ptr::copy_nonoverlapping(tls.raw_start as *const u8, block, raw);
            *tls_pointer = block as u64;
            if tls.index_address != 0 {
                core::ptr::write_unaligned(tls.index_address as *mut u32, 0);
            }
        }
    }

    // What guest ntdll runs before the executable: per module, in dependency order,
    // TLS callbacks then the DLL entry point. Windows does not call ntdll's entry.
    let block = map(&mut vm, size_of::<abi::StartBlock>())?.cast::<abi::StartBlock>();
    let mut routines = alloc::vec::Vec::new();
    for &i in &loader.init_order {
        let m = &loader.modules[i];
        if let Some(tls) = &m.tls {
            for &callback in &tls.callbacks {
                routines.push(abi::InitRoutine { routine: callback as u64, module: m.base as u64, kind: abi::INIT_TLS_CALLBACK });
            }
        }
        if m.is_dll && i != ntdll && m.entry != 0 {
            routines.push(abi::InitRoutine { routine: m.entry as u64, module: m.base as u64, kind: abi::INIT_DLL_MAIN });
        }
    }
    if routines.len() > abi::MAX_INIT_ROUTINES {
        return Err(StartError::Load(LoadError::Unsupported(alloc::format!("{} initialization routines", routines.len()))));
    }
    // SAFETY: fresh zeroed mapping sized for the block.
    unsafe {
        (*block).exe_entry = loader.modules[exe_index].entry as u64;
        (*block).count = routines.len() as u64;
        (&mut (*block).routines)[..routines.len()].copy_from_slice(&routines);
    }

    // Enter as if called: rsp is 16-byte aligned minus 8, with a zero return address
    // and the caller's 32-byte shadow space above it.
    let rsp = ((stack_base - 0x40) & !0xf) - 8;
    // SAFETY: inside the stack mapped above.
    unsafe { *(rsp as *mut u64) = 0 };

    let nt: &'static mut Nt<P> = Box::leak(Box::new(Nt::new(platform, handles, vm)));
    nt.set_exception_target(dispatcher as u64, stack_limit as u64);
    platform.run_guest(GuestEntry { entry: start_routine as u64, stack_pointer: rsp as u64, teb: teb as u64, arg0: block as u64 }, nt)
}
