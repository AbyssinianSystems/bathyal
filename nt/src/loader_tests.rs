// SPDX-License-Identifier: GPL-3.0-or-later
//! Loader unit tests: synthetic PE images built from windows-sys structures, loaded
//! through a mock platform that refuses every fixed-address mapping, so every image
//! takes the relocation path.

use alloc::vec;
use alloc::vec::Vec;
use core::mem::{size_of, zeroed};
use core::ptr;

use platform::Protection;
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_DIRECTORY_ENTRY_TLS,
    IMAGE_FILE_DLL,
    IMAGE_FILE_EXECUTABLE_IMAGE, IMAGE_FILE_HEADER, IMAGE_FILE_RELOCS_STRIPPED, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
    IMAGE_OPTIONAL_HEADER64, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, IMAGE_SECTION_HEADER,
};
use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_AMD64;
use windows_sys::Win32::System::SystemServices::{
    IMAGE_BASE_RELOCATION, IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_EXPORT_DIRECTORY, IMAGE_IMPORT_DESCRIPTOR,
    IMAGE_NT_SIGNATURE, IMAGE_ORDINAL_FLAG64, IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64, IMAGE_REL_BASED_HIGHLOW,
    IMAGE_TLS_DIRECTORY64,
};

use super::{ImageSource, LoadError, Loader, Tls};
use windows_sys::Win32::System::Memory::{PAGE_EXECUTE_READ, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS, PAGE_READONLY, PAGE_WRITECOPY};
use crate::pe::PeError;
use crate::test_support::{MockPlatform, PAGE};

const HEADERS_SIZE: usize = 0x200;
const SECTION_RVA: u32 = 0x1000;
const SECTION_SIZE: usize = 0x1000;
const IMAGE_SIZE: u32 = 0x2000;
const EXE_BASE: u64 = 0x1_4000_0000;
const DLL_BASE: u64 = 0x1_8000_0000;

#[derive(Default)]
struct Dlls(Vec<(&'static str, Vec<u8>)>);

impl ImageSource for Dlls {
    fn system_dll(&self, name: &str) -> Option<Vec<u8>> {
        self.0.iter().find(|(n, _)| *n == name).map(|(_, b)| b.clone())
    }
}

// ---- synthetic PE builder -----------------------------------------------------

fn put<T: Copy>(buf: &mut [u8], offset: usize, value: T) {
    assert!(offset + size_of::<T>() <= buf.len());
    // SAFETY: bounds checked; T is plain data.
    unsafe { ptr::write_unaligned(buf.as_mut_ptr().add(offset).cast::<T>(), value) };
}

/// A PE32+ image with one section at RVA 0x1000 holding everything.
struct Image {
    image_base: u64,
    characteristics: u16,
    entry: u32,
    section_characteristics: u32,
    dirs: Vec<(u16, u32, u32)>,
    section: Vec<u8>,
}

impl Image {
    fn exe() -> Self {
        Self::new(EXE_BASE, IMAGE_FILE_EXECUTABLE_IMAGE)
    }

    fn dll() -> Self {
        Self::new(DLL_BASE, IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL)
    }

    fn new(image_base: u64, characteristics: u16) -> Self {
        Self {
            image_base,
            characteristics,
            entry: 0,
            section_characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            dirs: Vec::new(),
            section: vec![0; SECTION_SIZE],
        }
    }

    /// Write `value` at image RVA `rva` (inside the section).
    fn at<T: Copy>(&mut self, rva: u32, value: T) -> &mut Self {
        put(&mut self.section, (rva - SECTION_RVA) as usize, value);
        self
    }

    fn bytes(&mut self, rva: u32, bytes: &[u8]) -> &mut Self {
        let off = (rva - SECTION_RVA) as usize;
        self.section[off..off + bytes.len()].copy_from_slice(bytes);
        self
    }

    fn dir(&mut self, index: u16, rva: u32, size: u32) -> &mut Self {
        self.dirs.push((index, rva, size));
        self
    }

    fn build(&self) -> Vec<u8> {
        let mut file = vec![0u8; HEADERS_SIZE + SECTION_SIZE];

        // SAFETY: windows-sys structures are plain data; all-zero is valid.
        let mut dos: IMAGE_DOS_HEADER = unsafe { zeroed() };
        dos.e_magic = IMAGE_DOS_SIGNATURE;
        dos.e_lfanew = 0x40;
        put(&mut file, 0, dos);
        put(&mut file, 0x40, IMAGE_NT_SIGNATURE);

        // SAFETY: as above.
        let mut fh: IMAGE_FILE_HEADER = unsafe { zeroed() };
        fh.Machine = IMAGE_FILE_MACHINE_AMD64;
        fh.NumberOfSections = 1;
        fh.SizeOfOptionalHeader = size_of::<IMAGE_OPTIONAL_HEADER64>() as u16;
        fh.Characteristics = self.characteristics;
        put(&mut file, 0x44, fh);

        // SAFETY: as above.
        let mut oh: IMAGE_OPTIONAL_HEADER64 = unsafe { zeroed() };
        oh.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        oh.AddressOfEntryPoint = self.entry;
        oh.ImageBase = self.image_base;
        oh.SectionAlignment = PAGE as u32;
        oh.FileAlignment = 0x200;
        oh.SizeOfImage = IMAGE_SIZE;
        oh.SizeOfHeaders = HEADERS_SIZE as u32;
        oh.NumberOfRvaAndSizes = 16;
        for &(index, rva, size) in &self.dirs {
            oh.DataDirectory[index as usize].VirtualAddress = rva;
            oh.DataDirectory[index as usize].Size = size;
        }
        let oh_offset = 0x44 + size_of::<IMAGE_FILE_HEADER>();
        put(&mut file, oh_offset, oh);

        // SAFETY: as above.
        let mut sh: IMAGE_SECTION_HEADER = unsafe { zeroed() };
        sh.Name = *b".data\0\0\0";
        sh.Misc.VirtualSize = SECTION_SIZE as u32;
        sh.VirtualAddress = SECTION_RVA;
        sh.SizeOfRawData = SECTION_SIZE as u32;
        sh.PointerToRawData = HEADERS_SIZE as u32;
        sh.Characteristics = self.section_characteristics;
        put(&mut file, oh_offset + size_of::<IMAGE_OPTIONAL_HEADER64>(), sh);

        file[HEADERS_SIZE..].copy_from_slice(&self.section);
        file
    }
}

/// A relocation block for the page at `page_rva` with the given (type, offset) entries.
fn reloc_block(image: &mut Image, rva: u32, page_rva: u32, entries: &[(u32, u16)]) -> u32 {
    let size = 8 + 2 * entries.len() as u32;
    image.at(rva, IMAGE_BASE_RELOCATION { VirtualAddress: page_rva, SizeOfBlock: size });
    for (i, &(kind, offset)) in entries.iter().enumerate() {
        image.at(rva + 8 + 2 * i as u32, ((kind as u16) << 12) | offset);
    }
    size
}

/// Export table at 0x1800: `functions` are RVAs (index 0 = ordinal `base`); `names`
/// map a name to a function index.
fn exports(image: &mut Image, base: u32, functions: &[u32], names: &[(&str, u16)]) {
    const DIR: u32 = 0x1800;
    const FUNCS: u32 = 0x1840;
    const NAMES: u32 = 0x1880;
    const ORDS: u32 = 0x18c0;
    const STRINGS: u32 = 0x1900;
    let mut string_rva = STRINGS;
    for (i, f) in functions.iter().enumerate() {
        image.at(FUNCS + 4 * i as u32, *f);
    }
    for (i, (name, index)) in names.iter().enumerate() {
        image.at(NAMES + 4 * i as u32, string_rva);
        image.at(ORDS + 2 * i as u32, *index);
        image.bytes(string_rva, name.as_bytes());
        string_rva += name.len() as u32 + 1;
    }
    image.at(
        DIR,
        IMAGE_EXPORT_DIRECTORY {
            Characteristics: 0,
            TimeDateStamp: 0,
            MajorVersion: 0,
            MinorVersion: 0,
            Name: 0,
            Base: base,
            NumberOfFunctions: functions.len() as u32,
            NumberOfNames: names.len() as u32,
            AddressOfFunctions: FUNCS,
            AddressOfNames: NAMES,
            AddressOfNameOrdinals: ORDS,
        },
    );
    image.dir(IMAGE_DIRECTORY_ENTRY_EXPORT, DIR, string_rva - DIR);
}

enum Imp<'a> {
    Name(&'a str),
    Ordinal(u16),
}

/// Import table at 0x1400 importing `imports` from `dll`. IAT at 0x1600.
const IAT: u32 = 0x1600;
fn imports(image: &mut Image, dll: &str, imports: &[Imp<'_>]) {
    const DESC: u32 = 0x1400;
    const LOOKUP: u32 = 0x1440;
    const STRINGS: u32 = 0x1500;
    let mut string_rva = STRINGS;
    image.bytes(string_rva, dll.as_bytes());
    let dll_name = string_rva;
    string_rva += dll.len() as u32 + 1;
    for (i, imp) in imports.iter().enumerate() {
        let thunk = match imp {
            Imp::Ordinal(n) => IMAGE_ORDINAL_FLAG64 | u64::from(*n),
            Imp::Name(name) => {
                let rva = string_rva;
                image.bytes(rva + 2, name.as_bytes()); // u16 hint, then the name
                string_rva += 2 + name.len() as u32 + 1;
                u64::from(rva)
            }
        };
        image.at(LOOKUP + 8 * i as u32, thunk);
        image.at(IAT + 8 * i as u32, thunk);
    }
    // SAFETY: plain data; all-zero is valid.
    let mut desc: IMAGE_IMPORT_DESCRIPTOR = unsafe { zeroed() };
    desc.Anonymous.OriginalFirstThunk = LOOKUP;
    desc.Name = dll_name;
    desc.FirstThunk = IAT;
    image.at(DESC, desc);
    image.dir(IMAGE_DIRECTORY_ENTRY_IMPORT, DESC, 2 * size_of::<IMAGE_IMPORT_DESCRIPTOR>() as u32);
}

fn load(exe: &Image, dlls: Dlls) -> (Result<usize, LoadError>, Vec<super::Module>, MockPlatform) {
    let platform = MockPlatform::default();
    let (result, modules) = {
        let mut loader = Loader::new(&platform, &dlls);
        let result = loader.load_exe("test.exe", &exe.build());
        (result, core::mem::take(&mut loader.modules))
    };
    (result, modules, platform)
}

fn read_u64(addr: usize) -> u64 {
    // SAFETY: tests read inside images the mock mapped.
    unsafe { ptr::read_unaligned(addr as *const u64) }
}

// ---- tests ------------------------------------------------------------------------

#[test]
fn relocates_dir64_when_preferred_base_is_taken() {
    let mut exe = Image::exe();
    exe.at(0x1100, EXE_BASE + 0x1100).at(0x1108, EXE_BASE + 0x1abc);
    let size = reloc_block(
        &mut exe,
        0x1200,
        SECTION_RVA,
        &[(IMAGE_REL_BASED_DIR64, 0x100), (IMAGE_REL_BASED_DIR64, 0x108), (IMAGE_REL_BASED_ABSOLUTE, 0)],
    );
    exe.dir(IMAGE_DIRECTORY_ENTRY_BASERELOC, 0x1200, size);

    let (result, modules, _) = load(&exe, Dlls::default());
    let m = &modules[result.unwrap()];
    assert_ne!(m.base as u64, EXE_BASE);
    assert_eq!(read_u64(m.base + 0x1100), m.base as u64 + 0x1100);
    assert_eq!(read_u64(m.base + 0x1108), m.base as u64 + 0x1abc);
}

#[test]
fn records_actual_base_in_mapped_optional_header() {
    let (result, modules, _) = load(&Image::exe(), Dlls::default());
    let m = &modules[result.unwrap()];
    let field = 0x44 + size_of::<IMAGE_FILE_HEADER>() + core::mem::offset_of!(IMAGE_OPTIONAL_HEADER64, ImageBase);
    assert_eq!(read_u64(m.base + field), m.base as u64);
}

#[test]
fn image_without_relocations_loads_anywhere_unchanged() {
    // The linker omits .reloc when there is nothing to fix; Bathyal's own DLLs do this.
    let mut exe = Image::exe();
    exe.at(0x1100, 0x1122_3344_5566_7788u64);
    let (result, modules, _) = load(&exe, Dlls::default());
    let m = &modules[result.unwrap()];
    assert_eq!(read_u64(m.base + 0x1100), 0x1122_3344_5566_7788);
}

#[test]
fn relocs_stripped_image_fails_when_preferred_base_is_taken() {
    let exe = Image::new(EXE_BASE, IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_RELOCS_STRIPPED);
    let (result, _, _) = load(&exe, Dlls::default());
    assert!(matches!(result, Err(LoadError::Map(..))), "{result:?}");
}

#[test]
fn unsupported_relocation_type_is_reported() {
    let mut exe = Image::exe();
    let size = reloc_block(&mut exe, 0x1200, SECTION_RVA, &[(IMAGE_REL_BASED_HIGHLOW, 0x100)]);
    exe.dir(IMAGE_DIRECTORY_ENTRY_BASERELOC, 0x1200, size);
    let (result, _, _) = load(&exe, Dlls::default());
    assert!(matches!(result, Err(LoadError::Unsupported(ref s)) if s.contains("relocation type 3")), "{result:?}");
}

#[test]
fn relocation_directory_past_image_end_is_rejected() {
    let mut exe = Image::exe();
    exe.dir(IMAGE_DIRECTORY_ENTRY_BASERELOC, 0x1ff8, 0x100);
    let (result, _, _) = load(&exe, Dlls::default());
    assert!(matches!(result, Err(LoadError::BadImage(_, PeError::Truncated))), "{result:?}");
}

fn dep_dll() -> Vec<u8> {
    let mut dll = Image::dll();
    // Ordinal base 5: index 0 is ordinal 5, index 1 is ordinal 6.
    exports(&mut dll, 5, &[0x1100, 0x1200], &[("Alpha", 0), ("Beta", 1)]);
    dll.build()
}

#[test]
fn resolves_imports_by_name_and_by_ordinal() {
    let mut exe = Image::exe();
    imports(&mut exe, "DEP.DLL", &[Imp::Name("Beta"), Imp::Ordinal(5), Imp::Name("Alpha"), Imp::Ordinal(6)]);
    let (result, modules, _) = load(&exe, Dlls(vec![("dep.dll", dep_dll())]));
    let exe = &modules[result.unwrap()];
    let dep = modules.iter().find(|m| m.name == "dep.dll").expect("dep.dll loaded, matched case-insensitively");
    let iat = |i: usize| read_u64(exe.base + IAT as usize + 8 * i);
    assert_eq!(iat(0), dep.base as u64 + 0x1200);
    assert_eq!(iat(1), dep.base as u64 + 0x1100);
    assert_eq!(iat(2), dep.base as u64 + 0x1100);
    assert_eq!(iat(3), dep.base as u64 + 0x1200);
}

#[test]
fn a_dll_imported_twice_is_loaded_once() {
    let mut exe = Image::exe();
    imports(&mut exe, "dep.dll", &[Imp::Name("Alpha")]);
    // A second descriptor for the same DLL, sharing the lookup table.
    // SAFETY: plain data; all-zero is valid.
    let mut desc: IMAGE_IMPORT_DESCRIPTOR = unsafe { zeroed() };
    desc.Anonymous.OriginalFirstThunk = 0x1440;
    desc.Name = 0x1500;
    desc.FirstThunk = 0x1700;
    exe.at(0x1400 + size_of::<IMAGE_IMPORT_DESCRIPTOR>() as u32, desc);
    exe.dir(IMAGE_DIRECTORY_ENTRY_IMPORT, 0x1400, 3 * size_of::<IMAGE_IMPORT_DESCRIPTOR>() as u32);
    let (result, modules, _) = load(&exe, Dlls(vec![("dep.dll", dep_dll())]));
    result.unwrap();
    assert_eq!(modules.len(), 2);
}

#[test]
fn missing_dll_is_dll_not_found() {
    let mut exe = Image::exe();
    imports(&mut exe, "nowhere.dll", &[Imp::Name("Alpha")]);
    let (result, _, _) = load(&exe, Dlls::default());
    assert!(matches!(result, Err(LoadError::DllNotFound(ref n)) if n == "nowhere.dll"), "{result:?}");
}

#[test]
fn missing_name_is_entry_point_not_found() {
    let mut exe = Image::exe();
    imports(&mut exe, "dep.dll", &[Imp::Name("Gamma")]);
    let (result, _, _) = load(&exe, Dlls(vec![("dep.dll", dep_dll())]));
    assert!(matches!(result, Err(LoadError::EntryPointNotFound { ref name, .. }) if name == "Gamma"), "{result:?}");
}

#[test]
fn every_unresolved_import_is_logged_before_failing() {
    // ADR-012: one run names every missing import, then fails with the first.
    let mut exe = Image::exe();
    imports(&mut exe, "dep.dll", &[Imp::Name("Gamma"), Imp::Name("Alpha"), Imp::Ordinal(7)]);
    let (result, _, platform) = load(&exe, Dlls(vec![("dep.dll", dep_dll())]));
    assert!(matches!(result, Err(LoadError::EntryPointNotFound { ref name, .. }) if name == "Gamma"), "{result:?}");
    let logs = platform.logs.borrow();
    assert!(logs.iter().any(|l| l.starts_with("test.exe imports dep.dll!Gamma: ")), "{logs:?}");
    assert!(logs.iter().any(|l| l.starts_with("test.exe imports dep.dll!#7: ")), "{logs:?}");
    assert!(!logs.iter().any(|l| l.contains("Alpha")), "{logs:?}");
    assert_eq!(logs.last().map(|l| l.as_str()), Some("2 unresolved imports"));
}

#[test]
fn a_missing_dll_is_logged_and_loading_continues() {
    let mut exe = Image::exe();
    imports(&mut exe, "nowhere.dll", &[Imp::Name("Alpha")]);
    let (result, _, platform) = load(&exe, Dlls::default());
    assert!(matches!(result, Err(LoadError::DllNotFound(ref n)) if n == "nowhere.dll"), "{result:?}");
    let logs = platform.logs.borrow();
    assert_eq!(logs.first().map(|l| l.as_str()), Some("test.exe imports nowhere.dll: DLL not found: nowhere.dll"), "{logs:?}");
}

#[test]
fn ordinal_out_of_range_is_entry_point_not_found() {
    for ordinal in [4, 7] {
        let mut exe = Image::exe();
        imports(&mut exe, "dep.dll", &[Imp::Ordinal(ordinal)]);
        let (result, _, _) = load(&exe, Dlls(vec![("dep.dll", dep_dll())]));
        assert!(matches!(result, Err(LoadError::EntryPointNotFound { .. })), "ordinal {ordinal}: {result:?}");
    }
}

/// fwd.dll: export 0 forwards to `target` (a function RVA inside the export
/// directory marks a forwarder string). Strings start at 0x1900: "Fwd", then target.
fn forwarding_dll(target: &str) -> Vec<u8> {
    let mut dll = Image::dll();
    exports(&mut dll, 1, &[0x1904], &[("Fwd", 0), (target, 0)]);
    dll.build()
}

#[test]
fn forwarded_exports_resolve_in_the_target_dll() {
    for target in ["DEP.Beta", "dep.#6"] {
        let mut exe = Image::exe();
        imports(&mut exe, "fwd.dll", &[Imp::Name("Fwd")]);
        let (result, modules, _) = load(&exe, Dlls(vec![("fwd.dll", forwarding_dll(target)), ("dep.dll", dep_dll())]));
        let exe = &modules[result.unwrap()];
        let dep = modules.iter().find(|m| m.name == "dep.dll").expect("forwarding loads the target DLL");
        // SAFETY: the IAT slot is inside the mapped image.
        let slot = unsafe { *((exe.base + 0x1600) as *const u64) } as usize;
        assert_eq!(slot, dep.base + 0x1200, "{target}");
    }
}

#[test]
fn malformed_or_looping_forwarders_are_bad_images() {
    for target in ["NoDot", "dep.#x", "fwd.Fwd"] {
        let mut exe = Image::exe();
        imports(&mut exe, "fwd.dll", &[Imp::Name("Fwd")]);
        let (result, _, _) = load(&exe, Dlls(vec![("fwd.dll", forwarding_dll(target)), ("dep.dll", dep_dll())]));
        assert!(matches!(result, Err(LoadError::BadImage(..))), "{target}: {result:?}");
    }
}

#[test]
fn import_name_outside_image_is_bad_image_not_a_crash() {
    let mut exe = Image::exe();
    imports(&mut exe, "dep.dll", &[Imp::Name("Alpha")]);
    exe.at(0x1440, 0xffff_0000u64); // lookup entry points far outside the image
    let (result, _, _) = load(&exe, Dlls(vec![("dep.dll", dep_dll())]));
    assert!(matches!(result, Err(LoadError::BadImage(_, PeError::Truncated))), "{result:?}");
}

#[test]
fn unterminated_dll_name_is_bad_image() {
    let mut exe = Image::exe();
    imports(&mut exe, "dep.dll", &[Imp::Name("Alpha")]);
    let fill = vec![b'a'; 0x2000 - 0x1f00];
    exe.bytes(0x1f00, &fill);
    // SAFETY: plain data; all-zero is valid.
    let mut desc: IMAGE_IMPORT_DESCRIPTOR = unsafe { zeroed() };
    desc.Anonymous.OriginalFirstThunk = 0x1440;
    desc.Name = 0x1f00;
    desc.FirstThunk = IAT;
    exe.at(0x1400, desc);
    let (result, _, _) = load(&exe, Dlls(vec![("dep.dll", dep_dll())]));
    assert!(matches!(result, Err(LoadError::BadImage(_, PeError::Truncated))), "{result:?}");
}

#[test]
fn entry_point_is_absolute_and_zero_means_none() {
    let mut exe = Image::exe();
    exe.entry = 0x1010;
    let (result, modules, _) = load(&exe, Dlls::default());
    let m = &modules[result.unwrap()];
    assert_eq!(m.entry, m.base + 0x1010);

    let (result, modules, _) = load(&Image::exe(), Dlls::default());
    assert_eq!(modules[result.unwrap()].entry, 0);
}

#[test]
fn section_and_header_protections() {
    // Windows protection recorded per page, and what the host is asked for.
    let cases = [
        (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE, PAGE_EXECUTE_READ, Protection::ReadExecute),
        (IMAGE_SCN_MEM_READ, PAGE_READONLY, Protection::ReadOnly),
        (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE, PAGE_WRITECOPY, Protection::ReadWrite),
        (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE, PAGE_EXECUTE_WRITECOPY, Protection::ReadWriteExecute),
        (0, PAGE_NOACCESS, Protection::NoAccess),
    ];
    for (characteristics, want, host) in cases {
        let mut exe = Image::exe();
        exe.section_characteristics = characteristics;
        let (result, modules, platform) = load(&exe, Dlls::default());
        let m = &modules[result.unwrap()];
        assert_eq!(m.page_protect[0], PAGE_READONLY, "headers");
        let section = &m.page_protect[SECTION_RVA as usize / PAGE..(SECTION_RVA as usize + SECTION_SIZE) / PAGE];
        assert!(section.iter().all(|&p| p == want), "{characteristics:#x}: {section:x?}");
        // Every page's host protection was set, in runs.
        let protects = platform.protects.borrow();
        let covered: usize = protects.iter().map(|&(_, len, _)| len).sum();
        assert_eq!(covered, m.size);
        let at_section = protects.iter().find(|&&(a, len, _)| a <= m.base + SECTION_RVA as usize && m.base + (SECTION_RVA as usize) < a + len);
        assert_eq!(at_section.map(|p| p.2), Some(host), "{characteristics:#x}: {protects:?}");
    }
}

#[test]
fn rejects_files_that_are_not_x64_or_x86_pe() {
    let good = Image::exe().build();

    let mut not_mz = good.clone();
    not_mz[0] = b'X';
    let mut wrong_machine = good.clone();
    put(&mut wrong_machine, 0x44, 0xaa64u16); // ARM64
    // An i386 machine with a PE32+ optional header.
    let mut bad_magic = good.clone();
    put(&mut bad_magic, 0x44, 0x014cu16);
    let truncated = good[..0x60].to_vec();

    for (bytes, want) in [
        (not_mz, PeError::NotPe),
        (wrong_machine, PeError::WrongMachine(0xaa64)),
        (bad_magic, PeError::BadMagic),
        (truncated, PeError::Truncated),
    ] {
        let platform = MockPlatform::default();
        let dlls = Dlls::default();
        let mut loader = Loader::new(&platform, &dlls);
        let result = loader.load_exe("test.exe", &bytes);
        assert!(matches!(result, Err(LoadError::BadImage(_, ref e)) if *e == want), "{want:?}: {result:?}");
    }
}

#[test]
fn tls_directory_is_read_with_relocated_addresses() {
    // TLS directory at 0x1a00, template 0x1b00..0x1b10, index at 0x1c00, callbacks
    // at 0x1a40 (two, then a terminating zero). All addresses are VAs, so each needs
    // a DIR64 relocation; the mock forces the image to move.
    let mut exe = Image::exe();
    let va = |rva: u32| EXE_BASE + u64::from(rva);
    exe.at(
        0x1a00,
        IMAGE_TLS_DIRECTORY64 {
            StartAddressOfRawData: va(0x1b00),
            EndAddressOfRawData: va(0x1b10),
            AddressOfIndex: va(0x1c00),
            AddressOfCallBacks: va(0x1a40),
            SizeOfZeroFill: 32,
            // SAFETY: plain data; all-zero is valid.
            Anonymous: unsafe { zeroed() },
        },
    );
    exe.at(0x1a40, va(0x1100)).at(0x1a48, va(0x1180)).at(0x1a50, 0u64);
    exe.dir(IMAGE_DIRECTORY_ENTRY_TLS, 0x1a00, size_of::<IMAGE_TLS_DIRECTORY64>() as u32);
    let fixups: Vec<(u32, u16)> = [0xa00u16, 0xa08, 0xa10, 0xa18, 0xa40, 0xa48].iter().map(|&o| (IMAGE_REL_BASED_DIR64, o)).collect();
    let size = reloc_block(&mut exe, 0x1300, SECTION_RVA, &fixups);
    exe.dir(IMAGE_DIRECTORY_ENTRY_BASERELOC, 0x1300, size);

    let (result, modules, _) = load(&exe, Dlls::default());
    let m = &modules[result.unwrap()];
    assert_eq!(
        m.tls,
        Some(Tls {
            raw_start: m.base + 0x1b00,
            raw_end: m.base + 0x1b10,
            zero_fill: 32,
            index_address: m.base + 0x1c00,
            callbacks: vec![m.base + 0x1100, m.base + 0x1180],
        })
    );
}

#[test]
fn tls_callback_outside_the_image_is_bad_image() {
    let mut exe = Image::exe();
    // SAFETY: plain data; all-zero is valid.
    let mut dir: IMAGE_TLS_DIRECTORY64 = unsafe { zeroed() };
    dir.AddressOfCallBacks = 0x10; // not inside any image
    exe.at(0x1a00, dir);
    exe.dir(IMAGE_DIRECTORY_ENTRY_TLS, 0x1a00, size_of::<IMAGE_TLS_DIRECTORY64>() as u32);
    let (result, _, _) = load(&exe, Dlls::default());
    assert!(matches!(result, Err(LoadError::BadImage(_, PeError::Truncated))), "{result:?}");
}

#[test]
fn modules_initialize_after_their_imports() {
    let mut exe = Image::exe();
    imports(&mut exe, "dep.dll", &[Imp::Name("Alpha")]);
    let platform = MockPlatform::default();
    let dlls = Dlls(vec![("dep.dll", dep_dll())]);
    let mut loader = Loader::new(&platform, &dlls);
    let exe_index = loader.load_exe("test.exe", &exe.build()).unwrap();
    let dep_index = loader.modules.iter().position(|m| m.name == "dep.dll").unwrap();
    assert_eq!(loader.init_order, vec![dep_index, exe_index]);
    assert!(loader.modules[dep_index].is_dll);
    assert!(!loader.modules[exe_index].is_dll);
}
