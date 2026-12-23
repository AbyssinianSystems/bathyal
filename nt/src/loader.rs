// SPDX-License-Identifier: GPL-3.0-or-later
//! Image loader: maps a PE image, applies base relocations, resolves imports against
//! other loaded images, and sets section protections.
//!
//! Milestone 1 scope: 64-bit images, imports by name or ordinal, DIR64 relocations.
//! Milestone 4 adds 32-bit images (HIGHLOW relocations, 32-bit thunks and TLS
//! directory), loaded below 2 GB for WoW64. A process's images all share the
//! executable's machine.
//! Also records what process start needs: initialization order (dependencies
//! first), each image's TLS directory, and the executable's stack reserve.
//! Forwarded exports are followed to the DLL they name. Not yet: delay imports.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ptr;

use platform::{Platform, Protection};
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_DIRECTORY_ENTRY_TLS,
    IMAGE_FILE_DLL, IMAGE_FILE_RELOCS_STRIPPED, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use windows_sys::Win32::System::SystemServices::{
    IMAGE_BASE_RELOCATION, IMAGE_EXPORT_DIRECTORY, IMAGE_IMPORT_DESCRIPTOR, IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64,
    IMAGE_REL_BASED_HIGHLOW, IMAGE_TLS_DIRECTORY32, IMAGE_TLS_DIRECTORY64, IMAGE_TLS_DIRECTORY64_0,
};

use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READ, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_READONLY, PAGE_WRITECOPY};

use crate::pe::{Machine, PeError, PeFile};
use crate::vm::host_protection;

use windows_sys::Win32::System::SystemServices::{IMAGE_ORDINAL_FLAG32, IMAGE_ORDINAL_FLAG64};

/// Where a 32-bit process's memory must end: 2 GB, as for an x86 image without
/// /LARGEADDRESSAWARE.
pub const WOW64_LIMIT: usize = 0x8000_0000;

/// Supplies DLL images by name. The runner implements this over Bathyal's guest DLLs.
pub trait ImageSource {
    /// The bytes of system DLL `name` (lowercase, for example `kernel32.dll`).
    fn system_dll(&self, name: &str) -> Option<Vec<u8>>;
}

#[derive(Debug)]
pub enum LoadError {
    BadImage(String, PeError),
    DllNotFound(String),
    EntryPointNotFound { dll: String, name: String },
    Unsupported(String),
    Map(String, platform::Error),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadImage(name, e) => write!(f, "{name}: not a valid PE image ({e:?})"),
            Self::DllNotFound(name) => write!(f, "DLL not found: {name}"),
            Self::EntryPointNotFound { dll, name } => write!(f, "entry point {name} not found in {dll}"),
            Self::Unsupported(what) => write!(f, "not implemented: {what}"),
            Self::Map(name, e) => write!(f, "{name}: cannot map image: {e}"),
        }
    }
}

/// A mapped image.
pub struct Module {
    /// Lowercase file name, for example `kernel32.dll`.
    pub name: String,
    pub base: usize,
    pub size: usize,
    /// Absolute entry point, or 0 if the image has none.
    pub entry: usize,
    pub is_dll: bool,
    /// The image's implicit TLS, if it has a TLS directory.
    pub tls: Option<Tls>,
    /// `SizeOfStackReserve` from the optional header.
    pub stack_reserve: u64,
    /// Each page's Windows protection, as set after loading.
    pub page_protect: Vec<u32>,
    machine: Machine,
    export_rva: u32,
    export_size: u32,
}

/// An image's TLS directory, with addresses made absolute (already relocated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    /// The TLS template: copied into each thread's TLS block.
    pub raw_start: usize,
    pub raw_end: usize,
    /// Zeroed bytes after the template.
    pub zero_fill: usize,
    /// Where the loader writes the image's TLS index (a u32).
    pub index_address: usize,
    /// TLS callbacks, in order.
    pub callbacks: Vec<usize>,
}

impl Module {
    /// Turn an absolute address the image recorded into an RVA inside the image.
    fn rva_of(&self, va: u64, len: usize) -> Result<u64, LoadError> {
        let rva = va.checked_sub(self.base as u64).ok_or_else(|| self.truncated())?;
        self.range(rva, len)?;
        Ok(rva)
    }

    /// A pointer-sized value at `rva`.
    fn read_pointer(&self, rva: u64) -> Result<u64, LoadError> {
        match self.machine {
            Machine::Amd64 => self.read(rva),
            Machine::I386 => self.read::<u32>(rva).map(u64::from),
        }
    }

    fn read_tls(&self, rva: u32) -> Result<Tls, LoadError> {
        let dir: IMAGE_TLS_DIRECTORY64 = match self.machine {
            Machine::Amd64 => self.read(rva.into())?,
            Machine::I386 => {
                let d: IMAGE_TLS_DIRECTORY32 = self.read(rva.into())?;
                IMAGE_TLS_DIRECTORY64 {
                    StartAddressOfRawData: d.StartAddressOfRawData.into(),
                    EndAddressOfRawData: d.EndAddressOfRawData.into(),
                    AddressOfIndex: d.AddressOfIndex.into(),
                    AddressOfCallBacks: d.AddressOfCallBacks.into(),
                    SizeOfZeroFill: d.SizeOfZeroFill,
                    // SAFETY: both members of the union are the same u32.
                    Anonymous: IMAGE_TLS_DIRECTORY64_0 { Characteristics: unsafe { d.Anonymous.Characteristics } },
                }
            }
        };
        let pointer = self.machine.pointer_size();
        let raw_len = dir.EndAddressOfRawData.checked_sub(dir.StartAddressOfRawData).ok_or_else(|| self.truncated())?;
        let raw_start = if raw_len == 0 { 0 } else { self.base + self.rva_of(dir.StartAddressOfRawData, raw_len as usize)? as usize };
        let index_address = if dir.AddressOfIndex == 0 { 0 } else { self.base + self.rva_of(dir.AddressOfIndex, 4)? as usize };
        let mut callbacks = Vec::new();
        if dir.AddressOfCallBacks != 0 {
            let mut rva = self.rva_of(dir.AddressOfCallBacks, pointer)?;
            loop {
                let callback = self.read_pointer(rva)?;
                if callback == 0 {
                    break;
                }
                callbacks.push(self.base + self.rva_of(callback, 1)? as usize);
                rva += pointer as u64;
            }
        }
        Ok(Tls { raw_start, raw_end: raw_start + raw_len as usize, zero_fill: dir.SizeOfZeroFill as usize, index_address, callbacks })
    }

    fn truncated(&self) -> LoadError {
        LoadError::BadImage(self.name.clone(), PeError::Truncated)
    }

    /// Check that `len` bytes at `rva` lie inside the image; return the absolute address.
    fn range(&self, rva: u64, len: usize) -> Result<usize, LoadError> {
        let end = rva.checked_add(len as u64).ok_or_else(|| self.truncated())?;
        if end > self.size as u64 {
            return Err(self.truncated());
        }
        Ok(self.base + rva as usize)
    }

    /// Read a `T` at `rva`. RVAs come from the image itself, so they are untrusted.
    fn read<T: Copy>(&self, rva: u64) -> Result<T, LoadError> {
        let addr = self.range(rva, core::mem::size_of::<T>())?;
        // SAFETY: inside the image, which stays mapped and readable while loading.
        Ok(unsafe { ptr::read_unaligned(addr as *const T) })
    }

    /// The NUL-terminated string at `rva`, without the NUL. Must end inside the image.
    fn cstr(&self, rva: u64) -> Result<&[u8], LoadError> {
        let start = self.range(rva, 0)?;
        let max = self.size - rva as usize;
        // SAFETY: the range stays inside the mapped image.
        let bytes = unsafe { core::slice::from_raw_parts(start as *const u8, max) };
        let len = bytes.iter().position(|&b| b == 0).ok_or_else(|| self.truncated())?;
        Ok(&bytes[..len])
    }

    /// Resolve an export by name or ordinal to an absolute address, or to the
    /// export it forwards to.
    fn export(&self, import: &Import) -> Result<Export, LoadError> {
        let not_found = || LoadError::EntryPointNotFound { dll: self.name.clone(), name: import.to_string() };
        if self.export_rva == 0 {
            return Err(not_found());
        }
        let dir: IMAGE_EXPORT_DIRECTORY = self.read(self.export_rva.into())?;
        let index = match import {
            Import::Ordinal(ordinal) => (*ordinal as u32).checked_sub(dir.Base).ok_or_else(not_found)?,
            Import::Name(name) => {
                let mut found = None;
                for i in 0..dir.NumberOfNames {
                    let name_rva: u32 = self.read(u64::from(dir.AddressOfNames) + 4 * u64::from(i))?;
                    if self.cstr(name_rva.into())? == name.as_bytes() {
                        let ordinal_index: u16 = self.read(u64::from(dir.AddressOfNameOrdinals) + 2 * u64::from(i))?;
                        found = Some(ordinal_index as u32);
                        break;
                    }
                }
                found.ok_or_else(not_found)?
            }
        };
        if index >= dir.NumberOfFunctions {
            return Err(not_found());
        }
        let rva: u32 = self.read(u64::from(dir.AddressOfFunctions) + 4 * u64::from(index))?;
        if rva == 0 {
            return Err(not_found());
        }
        if rva >= self.export_rva && u64::from(rva) < u64::from(self.export_rva) + u64::from(self.export_size) {
            // A forwarder: "DLL.Name" or "DLL.#Ordinal", the DLL without extension.
            let text = String::from_utf8_lossy(self.cstr(rva.into())?).into_owned();
            let bad = || LoadError::BadImage(self.name.clone(), PeError::NotPe);
            let (dll, target) = text.rsplit_once('.').ok_or_else(bad)?;
            let target = match target.strip_prefix('#') {
                Some(n) => Import::Ordinal(n.parse().map_err(|_| bad())?),
                None => Import::Name(target.into()),
            };
            return Ok(Export::Forward(alloc::format!("{}.dll", dll.to_ascii_lowercase()), target));
        }
        self.range(rva.into(), 1).map(Export::Address)
    }
}

enum Export {
    Address(usize),
    /// Forwarded to an export of another DLL (lowercase file name).
    Forward(String, Import),
}

#[derive(Clone)]
enum Import {
    Name(String),
    Ordinal(u16),
}

impl fmt::Display for Import {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ordinal(n) => write!(f, "#{n}"),
        }
    }
}

pub struct Loader<'a, P: Platform> {
    platform: &'a P,
    source: &'a dyn ImageSource,
    /// The executable's machine, which every DLL must share; `None` before it loads.
    pub machine: Option<Machine>,
    pub modules: Vec<Module>,
    /// Module indexes in initialization order: every module after its imports.
    pub init_order: Vec<usize>,
    /// Imports that did not resolve, collected so one run logs all of them (ADR-012).
    unresolved: Vec<Unresolved>,
}

/// An import that did not resolve: which image needed it, and why it failed.
struct Unresolved {
    importer: String,
    import: String,
    error: LoadError,
}

impl<'a, P: Platform> Loader<'a, P> {
    pub fn new(platform: &'a P, source: &'a dyn ImageSource) -> Self {
        Self { platform, source, machine: None, modules: Vec::new(), init_order: Vec::new(), unresolved: Vec::new() }
    }

    /// Load the main executable and, recursively, everything it imports.
    /// Returns the index of the executable in `modules`.
    pub fn load_exe(&mut self, name: &str, bytes: &[u8]) -> Result<usize, LoadError> {
        let result = self.load(&name.to_ascii_lowercase(), bytes);
        self.check_unresolved(result)
    }

    /// Load a system DLL (and its imports) by name, if not loaded yet.
    pub fn load_system(&mut self, name: &str) -> Result<usize, LoadError> {
        let result = self.load_dll(name);
        self.check_unresolved(result)
    }

    /// The address of export `name` in module `index`.
    pub fn export_address(&mut self, index: usize, name: &str) -> Result<usize, LoadError> {
        let result = self.resolve(index, Import::Name(name.into()));
        self.check_unresolved(result)
    }

    /// Strict loading (ADR-012): log every import that did not resolve, then fail
    /// with the first one's error, as Windows fails the load. An error that stopped
    /// the load itself (a bad image, a mapping failure) wins over a missing import.
    fn check_unresolved<T>(&mut self, result: Result<T, LoadError>) -> Result<T, LoadError> {
        let unresolved = core::mem::take(&mut self.unresolved);
        for u in &unresolved {
            self.platform.log(format_args!("{} imports {}: {}", u.importer, u.import, u.error));
        }
        if !unresolved.is_empty() {
            self.platform.log(format_args!("{} unresolved imports", unresolved.len()));
        }
        let first = unresolved.into_iter().next();
        match (result, first) {
            (Err(e), _) => Err(e),
            (Ok(_), Some(u)) => Err(u.error),
            (Ok(v), None) => Ok(v),
        }
    }

    /// Resolve `import` in module `index`, loading and following forwarders.
    fn resolve(&mut self, mut index: usize, mut import: Import) -> Result<usize, LoadError> {
        // Windows forwarder chains are short; a long one is a loop.
        for _ in 0..8 {
            match self.modules[index].export(&import)? {
                Export::Address(address) => return Ok(address),
                Export::Forward(dll, target) => {
                    index = self.load_dll(&dll)?;
                    import = target;
                }
            }
        }
        Err(LoadError::BadImage(self.modules[index].name.clone(), PeError::NotPe))
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.modules.iter().position(|m| m.name == name)
    }

    fn load_dll(&mut self, name: &str) -> Result<usize, LoadError> {
        let name = name.to_ascii_lowercase();
        if let Some(i) = self.find(&name) {
            return Ok(i);
        }
        let bytes = self.source.system_dll(&name).ok_or_else(|| LoadError::DllNotFound(name.clone()))?;
        self.load(&name, &bytes)
    }

    fn load(&mut self, name: &str, bytes: &[u8]) -> Result<usize, LoadError> {
        let pe = PeFile::parse(bytes).map_err(|e| LoadError::BadImage(name.into(), e))?;
        match self.machine {
            None => self.machine = Some(pe.machine),
            Some(m) if m != pe.machine => {
                return Err(LoadError::Unsupported(alloc::format!("{name}: {:?} image in a {m:?} process", pe.machine)));
            }
            Some(_) => {}
        }
        let page = self.platform.page_size();
        let size = align_up(pe.optional.SizeOfImage as usize, page);
        let preferred = pe.optional.ImageBase as usize;
        let limit = (pe.machine == Machine::I386).then_some(WOW64_LIMIT);
        let fits = |base: usize| limit.is_none_or(|l| base.checked_add(size).is_some_and(|end| end <= l));

        let at_preferred = if fits(preferred) { self.platform.map(Some(preferred), size, Protection::ReadWrite) } else { Err(platform::Error::new(platform::ErrorKind::Other, 0)) };
        let base = match at_preferred {
            Ok(p) => p as usize,
            Err(_) if pe.file_header.Characteristics & IMAGE_FILE_RELOCS_STRIPPED == 0 => {
                let mapped = match limit {
                    Some(l) => self.platform.map_below(l, size, Protection::ReadWrite),
                    None => self.platform.map(None, size, Protection::ReadWrite),
                };
                mapped.map_err(|e| LoadError::Map(name.into(), e))? as usize
            }
            Err(e) => return Err(LoadError::Map(name.into(), e)),
        };

        // Copy headers and sections.
        let headers = (pe.optional.SizeOfHeaders as usize).min(bytes.len()).min(size);
        // SAFETY: destination is our fresh mapping of `size` bytes; sources are bounds checked.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), base as *mut u8, headers) };
        for s in &pe.sections {
            let raw = (s.SizeOfRawData as usize).min(unsafe { s.Misc.VirtualSize } as usize);
            let src = s.PointerToRawData as usize;
            let dst = s.VirtualAddress as usize;
            if raw == 0 {
                continue;
            }
            if src + raw > bytes.len() || dst + raw > size {
                return Err(LoadError::BadImage(name.into(), PeError::Truncated));
            }
            // SAFETY: both ranges checked above.
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr().add(src), (base + dst) as *mut u8, raw) };
        }

        if base != preferred {
            self.relocate(name, &pe, base, size)?;
            // Record the actual base in the mapped optional header, as Windows does.
            let (field, width) = pe.image_base_field();
            if field + width <= headers {
                // SAFETY: inside the mapped headers.
                unsafe {
                    match width {
                        8 => ptr::write_unaligned((base + field) as *mut u64, base as u64),
                        _ => ptr::write_unaligned((base + field) as *mut u32, base as u32),
                    }
                }
            }
        }

        let export = pe.directory(IMAGE_DIRECTORY_ENTRY_EXPORT);
        let entry_rva = pe.optional.AddressOfEntryPoint as usize;
        self.modules.push(Module {
            name: name.into(),
            base,
            size,
            entry: if entry_rva != 0 { base + entry_rva } else { 0 },
            is_dll: pe.file_header.Characteristics & IMAGE_FILE_DLL != 0,
            tls: None,
            stack_reserve: pe.optional.SizeOfStackReserve,
            page_protect: Vec::new(),
            machine: pe.machine,
            export_rva: export.map_or(0, |d| d.VirtualAddress),
            export_size: export.map_or(0, |d| d.Size),
        });
        let index = self.modules.len() - 1;
        if let Some(dir) = pe.directory(IMAGE_DIRECTORY_ENTRY_TLS) {
            let tls = self.modules[index].read_tls(dir.VirtualAddress)?;
            self.modules[index].tls = Some(tls);
        }

        self.resolve_imports(index, &pe)?;
        self.protect_sections(index, &pe)?;
        self.init_order.push(index);
        Ok(index)
    }

    fn relocate(&self, name: &str, pe: &PeFile, base: usize, size: usize) -> Result<(), LoadError> {
        // The caller only relocates images not marked IMAGE_FILE_RELOCS_STRIPPED. Such an
        // image with no relocation directory has no absolute addresses to fix (the
        // linker omits an empty .reloc), so it loads anywhere as is.
        let Some(dir) = pe.directory(IMAGE_DIRECTORY_ENTRY_BASERELOC) else {
            return Ok(());
        };
        let delta = (base as u64).wrapping_sub(pe.optional.ImageBase);
        let mut offset = dir.VirtualAddress as usize;
        let end = offset + dir.Size as usize;
        if end > size {
            return Err(LoadError::BadImage(name.into(), PeError::Truncated));
        }
        while offset + 8 <= end {
            // SAFETY: inside the mapped image (directory bounds come from the image).
            let block: IMAGE_BASE_RELOCATION = unsafe { ptr::read_unaligned((base + offset) as *const _) };
            let block_size = block.SizeOfBlock as usize;
            if block_size < 8 || offset + block_size > end {
                break;
            }
            for i in 0..(block_size - 8) / 2 {
                // SAFETY: inside this relocation block.
                let entry: u16 = unsafe { ptr::read_unaligned((base + offset + 8 + 2 * i) as *const u16) };
                let kind = (entry >> 12) as u32;
                let target = block.VirtualAddress as usize + (entry & 0xfff) as usize;
                match kind {
                    IMAGE_REL_BASED_ABSOLUTE => {}
                    IMAGE_REL_BASED_DIR64 if pe.machine == Machine::Amd64 && target + 8 <= size => {
                        let p = (base + target) as *mut u64;
                        // SAFETY: bounds checked against the image size.
                        unsafe { ptr::write_unaligned(p, ptr::read_unaligned(p).wrapping_add(delta)) };
                    }
                    IMAGE_REL_BASED_HIGHLOW if pe.machine == Machine::I386 && target + 4 <= size => {
                        let p = (base + target) as *mut u32;
                        // SAFETY: bounds checked against the image size.
                        unsafe { ptr::write_unaligned(p, ptr::read_unaligned(p).wrapping_add(delta as u32)) };
                    }
                    _ => return Err(LoadError::Unsupported(alloc::format!("{name}: relocation type {kind}"))),
                }
            }
            offset += block_size;
        }
        Ok(())
    }

    fn resolve_imports(&mut self, index: usize, pe: &PeFile) -> Result<(), LoadError> {
        let Some(dir) = pe.directory(IMAGE_DIRECTORY_ENTRY_IMPORT) else {
            return Ok(());
        };
        let mut offset = u64::from(dir.VirtualAddress);
        loop {
            let desc: IMAGE_IMPORT_DESCRIPTOR = self.modules[index].read(offset)?;
            if desc.Name == 0 {
                break;
            }
            let dll = String::from_utf8_lossy(self.modules[index].cstr(desc.Name.into())?).into_owned();
            let dep = match self.load_dll(&dll) {
                Ok(dep) => dep,
                Err(error @ LoadError::DllNotFound(_)) => {
                    // Its imports cannot be checked without it; record the DLL once.
                    let importer = self.modules[index].name.clone();
                    self.unresolved.push(Unresolved { importer, import: dll.to_ascii_lowercase(), error });
                    offset += core::mem::size_of::<IMAGE_IMPORT_DESCRIPTOR>() as u64;
                    continue;
                }
                Err(e) => return Err(e),
            };
            // SAFETY: union of two u32 fields.
            let lookup = match unsafe { desc.Anonymous.OriginalFirstThunk } {
                0 => desc.FirstThunk,
                rva => rva,
            };
            let pointer = pe.machine.pointer_size() as u64;
            let ordinal_flag = match pe.machine {
                Machine::Amd64 => IMAGE_ORDINAL_FLAG64,
                Machine::I386 => u64::from(IMAGE_ORDINAL_FLAG32),
            };
            let mut i = 0;
            loop {
                let thunk = self.modules[index].read_pointer(u64::from(lookup) + pointer * i)?;
                if thunk == 0 {
                    break;
                }
                let import = if thunk & ordinal_flag != 0 {
                    Import::Ordinal(thunk as u16)
                } else {
                    // IMAGE_IMPORT_BY_NAME: a u16 hint, then the name.
                    let name = self.modules[index].cstr(thunk.checked_add(2).ok_or_else(|| self.modules[index].truncated())?)?;
                    Import::Name(String::from_utf8_lossy(name).into_owned())
                };
                let address = match self.resolve(dep, import.clone()) {
                    Ok(address) => address,
                    Err(error @ (LoadError::EntryPointNotFound { .. } | LoadError::DllNotFound(_))) => {
                        // Leave the slot as is: the load fails once every import is checked.
                        let importer = self.modules[index].name.clone();
                        let import = alloc::format!("{}!{import}", self.modules[dep].name);
                        self.unresolved.push(Unresolved { importer, import, error });
                        i += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                let slot = self.modules[index].range(u64::from(desc.FirstThunk) + pointer * i, pointer as usize)?;
                // SAFETY: checked inside the mapped image, still writable here. A 32-bit
                // process's images all lie below 2 GB, so the address fits.
                unsafe {
                    match pe.machine {
                        Machine::Amd64 => ptr::write_unaligned(slot as *mut u64, address as u64),
                        Machine::I386 => ptr::write_unaligned(slot as *mut u32, address as u32),
                    }
                }
                i += 1;
            }
            offset += core::mem::size_of::<IMAGE_IMPORT_DESCRIPTOR>() as u64;
        }
        Ok(())
    }

    /// Give each page its Windows protection: headers read-only, sections from their
    /// characteristics (writable ones copy-on-write, as Windows maps images), and
    /// pages no section covers left writable. Records them in `page_protect`.
    fn protect_sections(&mut self, index: usize, pe: &PeFile) -> Result<(), LoadError> {
        let page = self.platform.page_size();
        let m = &self.modules[index];
        let mut pages = vec![PAGE_WRITECOPY; m.size / page];
        let headers = align_up(pe.optional.SizeOfHeaders as usize, page).min(m.size);
        pages[..headers / page].fill(PAGE_READONLY);
        for s in &pe.sections {
            let start = s.VirtualAddress as usize;
            let len = align_up((unsafe { s.Misc.VirtualSize } as usize).max(s.SizeOfRawData as usize), page);
            if len == 0 || !start.is_multiple_of(page) || start + len > m.size {
                continue;
            }
            let c = s.Characteristics;
            let prot = match (c & IMAGE_SCN_MEM_READ != 0, c & IMAGE_SCN_MEM_WRITE != 0, c & IMAGE_SCN_MEM_EXECUTE != 0) {
                (_, true, true) => PAGE_EXECUTE_WRITECOPY,
                (_, true, false) => PAGE_WRITECOPY,
                (_, false, true) => PAGE_EXECUTE_READ,
                (true, false, false) => PAGE_READONLY,
                (false, false, false) => PAGE_NOACCESS,
            };
            pages[start / page..(start + len) / page].fill(prot);
        }
        // Apply runs of equal protection.
        let mut i = 0;
        while i < pages.len() {
            let run = pages[i..].iter().take_while(|&&p| p == pages[i]).count();
            let addr = (m.base + i * page) as *mut u8;
            self.platform.protect(addr, run * page, host_protection(pages[i])).map_err(|e| LoadError::Map(m.name.clone(), e))?;
            i += run;
        }
        self.modules[index].page_protect = pages;
        Ok(())
    }
}

/// `value` rounded up to a multiple of `align` (a power of two). Only for values
/// that cannot come near `usize::MAX`, such as u32 header fields; guest-supplied
/// sizes go through [`checked_align_up`].
pub fn align_up(value: usize, align: usize) -> usize {
    checked_align_up(value, align).expect("align_up overflow")
}

/// `value` rounded up to a multiple of `align` (a power of two), or `None` if that
/// does not fit in a `usize`.
pub fn checked_align_up(value: usize, align: usize) -> Option<usize> {
    Some(value.checked_add(align - 1)? & !(align - 1))
}

#[cfg(test)]
#[path = "loader_tests.rs"]
mod tests;
