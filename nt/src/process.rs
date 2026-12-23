// SPDX-License-Identifier: GPL-3.0-or-later
//! Process start: load the executable, build the PEB, process parameters, TEB and
//! stack, then hand the thread to the guest.
//!
//! A 32-bit executable gets a WoW64 process (`docs/wow64.md`): 32-bit DLLs, memory
//! below 2 GB, and threads with a 32-bit TEB in compatibility mode. Its guest ntdll
//! builds the 32-bit PEB from `abi::ProcessInfo`.

use alloc::boxed::Box;
use core::convert::Infallible;
use core::fmt;
use core::mem::size_of;

use platform::{Platform, StdStream};
use windows_sys::Win32::Foundation::{NTSTATUS, UNICODE_STRING};
use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::{PEB, RTL_USER_PROCESS_PARAMETERS};

use crate::abi;
use crate::handles::{Handles, Object};
use crate::loader::{ImageSource, LoadError, Loader};
use crate::pe::Machine;
use crate::syscalls::{thread_entry, Nt, Shared, ThreadSetup};
use crate::thread::{self, TlsTemplate};
use crate::vm::AddressSpace;

/// Guest ntdll's process start routine (see `abi::StartBlock`).
const PROCESS_START: &str = "BathyalProcessStart";
/// Guest ntdll's exception dispatcher (see `exception`).
const EXCEPTION_DISPATCHER: &str = "BathyalExceptionDispatcher";
/// Guest ntdll's thread start routine: `BathyalThreadStart(start, argument)`.
const THREAD_START: &str = "BathyalThreadStart";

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

/// Everything a 32-bit process can see lies below 2 GB (`docs/wow64.md`).
const WOW64_LIMIT: usize = 0x8000_0000;

/// Load `exe` and run it on the current thread. Returns only on failure, before any
/// guest code has run.
pub fn start<P: Platform>(platform: &'static P, exe_name: &str, exe: &[u8], source: &dyn ImageSource) -> Result<Infallible, StartError> {
    let mut loader = Loader::new(platform, source);
    // The executable decides the process's machine, and so which ntdll loads.
    let machine = crate::pe::machine(exe).map_err(|e| StartError::Load(LoadError::BadImage(exe_name.into(), e)))?;
    loader.machine = Some(machine);
    let wow64 = machine == Machine::I386;
    // Every process has ntdll, imported or not; it holds the process start routine.
    let ntdll = loader.load_system("ntdll.dll").map_err(StartError::Load)?;
    let exe_index = loader.load_exe(exe_name, exe).map_err(StartError::Load)?;
    let start_routine = loader.export_address(ntdll, PROCESS_START).map_err(StartError::Load)?;
    let dispatcher = loader.export_address(ntdll, EXCEPTION_DISPATCHER).map_err(StartError::Load)?;
    let thread_start = loader.export_address(ntdll, THREAD_START).map_err(StartError::Load)?;

    let mut handles = Handles::default();
    let std_handles = [
        handles.insert(Object::Std(StdStream::Input)),
        handles.insert(Object::Std(StdStream::Output)),
        handles.insert(Object::Std(StdStream::Error)),
    ];

    // Every image, then everything process start allocates, goes in the address space.
    let page = platform.page_size();
    let mut vm = if wow64 { AddressSpace::new_wow64(page) } else { AddressSpace::new(page) };
    for m in &loader.modules {
        vm.add_image(m.base, m.size, m.page_protect.clone());
    }
    let allocate = |vm: &mut AddressSpace, addr: usize, len: usize, kind: u32| {
        vm.allocate(platform, addr, len, kind, PAGE_READWRITE).map(|(base, _)| base).map_err(StartError::Memory)
    };
    let map = |vm: &mut AddressSpace, len: usize| allocate(vm, 0, len, MEM_RESERVE | MEM_COMMIT).map(|base| base as *mut u8);

    // Process parameters: standard handles, image path, command line and current
    // directory. Until the C: drive prefix exists (M7) the first two are just the
    // executable's file name, quoted in the command line if it contains a space, and
    // the current directory is the root of drive C:, the host working directory.
    let image_path: alloc::vec::Vec<u16> = exe_name.encode_utf16().collect();
    let current_directory: alloc::vec::Vec<u16> = abi::DRIVE_ROOT.encode_utf16().collect();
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
    let strings_size = 2 * (image_path.len() + command_line.len() + current_directory.len() + 3);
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
        // CurrentDirectory.DosPath: a UNICODE_STRING over two pointer slots.
        let dos_path = (&raw mut (*params).Reserved2[abi::PARAMS_CURRENT_DIRECTORY_SLOT]).cast::<UNICODE_STRING>();
        core::ptr::copy_nonoverlapping(current_directory.as_ptr(), cursor, current_directory.len());
        let length = (2 * current_directory.len()) as u16;
        dos_path.write(UNICODE_STRING { Length: length, MaximumLength: length + 2, Buffer: cursor });
    }

    let peb = map(&mut vm, size_of::<PEB>())?.cast::<PEB>();
    let image_base = loader.modules[exe_index].base;
    // SAFETY: fresh zeroed mapping large enough for the struct.
    unsafe {
        (*peb).ProcessParameters = params;
        (*peb).Reserved3[abi::PEB_IMAGE_BASE_SLOT] = image_base as *mut _;
    }

    // Implicit TLS: the executable gets index 0. DLLs with a TLS directory are not
    // supported yet (Windows supports them since Vista).
    let mut tls_template = None;
    for &i in &loader.init_order {
        let m = &loader.modules[i];
        let Some(tls) = &m.tls else { continue };
        if i != exe_index {
            platform.log(format_args!("{}: TLS directory in a DLL: STATUS_NOT_IMPLEMENTED", m.name));
            return Err(StartError::Load(LoadError::Unsupported(alloc::format!("TLS in DLL {}", m.name))));
        }
        tls_template = Some(TlsTemplate { start: tls.raw_start, len: tls.raw_end - tls.raw_start, zero_fill: tls.zero_fill });
        if tls.index_address != 0 {
            // SAFETY: inside the mapped image (checked by the loader).
            unsafe { core::ptr::write_unaligned(tls.index_address as *mut u32, 0) };
        }
    }
    // What guest ntdll runs before the executable: per module, in dependency order,
    // TLS callbacks then the DLL entry point. Windows does not call ntdll's entry.
    // A 32-bit process's block is a StartBlock32: the start block, then the facts its
    // ntdll needs for the 32-bit PEB. The strings are the process parameters' own,
    // which lie below 2 GB like all of its memory.
    let block_size = if wow64 { size_of::<abi::StartBlock32>() } else { size_of::<abi::StartBlock>() };
    let block = map(&mut vm, block_size)?.cast::<abi::StartBlock>();
    if wow64 {
        // SAFETY: fresh zeroed mapping sized for a StartBlock32; params was filled above.
        unsafe {
            let string = |s: &UNICODE_STRING| [s.Buffer as u64, u64::from(s.Length)];
            let info = &mut (*block.cast::<abi::StartBlock32>()).process;
            for (i, h) in std_handles.iter().enumerate() {
                info.std_handles[i] = *h;
            }
            info.image_base = image_base as u64;
            info.image_path = string(&(*params).ImagePathName);
            info.command_line = string(&(*params).CommandLine);
            info.current_directory = string(&*(&raw const (*params).Reserved2[abi::PARAMS_CURRENT_DIRECTORY_SLOT]).cast::<UNICODE_STRING>());
        }
        let stubs = crate::wow64_stub::map(platform, WOW64_LIMIT).map_err(|e| {
            platform.log(format_args!("cannot map the WoW64 system call stub: {e}"));
            StartError::Memory(windows_sys::Win32::Foundation::STATUS_NO_MEMORY)
        })?;
        // SAFETY: as above.
        unsafe {
            let info = &mut (*block.cast::<abi::StartBlock32>()).process;
            info.syscall_stub = stubs.syscall;
            info.clock_stub = stubs.clock;
        }
    }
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
        (*block).clock = platform.guest_clock().unwrap_or(0);
        (*block).count = routines.len() as u64;
        (&mut (*block).routines)[..routines.len()].copy_from_slice(&routines);
    }

    let mut nt = Nt::new(platform, handles, vm);
    nt.set_exception_dispatcher(dispatcher as u64);
    let stack_reserve = usize::try_from(loader.modules[exe_index].stack_reserve).unwrap_or(thread::MAX_STACK);
    nt.set_thread_setup(ThreadSetup { peb: peb as u64, start: thread_start as u64, stack_reserve, tls: tls_template, wow64 });
    let (main, rsp) = nt.new_thread(0).map_err(StartError::Memory)?;
    let shared: &'static Shared<P> = Box::leak(Box::new(Shared::new(platform, nt)));
    platform.run_guest(thread_entry(&main, start_routine as u64, rsp, block as u64, 0), shared)
}
