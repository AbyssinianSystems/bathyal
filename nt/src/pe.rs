// SPDX-License-Identifier: GPL-3.0-or-later
//! PE file parsing: headers, sections, data directories.
//!
//! Structure layouts come from windows-sys (windows-rs metadata). Reads are unaligned
//! and bounds-checked against the file, since the file is untrusted input.
//!
//! x64 (PE32+) and x86 (PE32) images both parse into the PE32+ optional header: the
//! PE32 fields widen one for one, and its BaseOfData, which PE32+ lacks, is dropped.

use alloc::vec::Vec;
use core::mem::size_of;
use core::ptr;

use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_DATA_DIRECTORY, IMAGE_FILE_HEADER, IMAGE_NT_HEADERS64, IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
    IMAGE_OPTIONAL_HEADER32, IMAGE_OPTIONAL_HEADER64, IMAGE_SECTION_HEADER,
};
use windows_sys::Win32::System::SystemServices::{IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE};

use windows_sys::Win32::System::SystemInformation::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    Truncated,
    NotPe,
    /// The optional header's magic does not match the machine.
    BadMagic,
    WrongMachine(u16),
}

/// The processor an image is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    /// x64, PE32+.
    Amd64,
    /// x86, PE32: runs under WoW64 (`docs/wow64.md`).
    I386,
}

impl Machine {
    /// Bytes in a pointer: import thunks, TLS directory fields.
    pub fn pointer_size(self) -> usize {
        match self {
            Self::Amd64 => 8,
            Self::I386 => 4,
        }
    }
}

/// The machine `bytes` is built for, from its headers alone.
pub fn machine(bytes: &[u8]) -> Result<Machine, PeError> {
    PeFile::parse(bytes).map(|pe| pe.machine)
}

/// Read a `T` from `bytes` at `offset`, if it fits.
pub fn read<T: Copy>(bytes: &[u8], offset: usize) -> Result<T, PeError> {
    let end = offset.checked_add(size_of::<T>()).ok_or(PeError::Truncated)?;
    if end > bytes.len() {
        return Err(PeError::Truncated);
    }
    // SAFETY: bounds checked above; T is plain old data from windows-sys.
    Ok(unsafe { ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<T>()) })
}

/// A parsed PE32 or PE32+ file.
pub struct PeFile {
    pub machine: Machine,
    pub file_header: IMAGE_FILE_HEADER,
    /// A PE32 image's optional header, widened.
    pub optional: IMAGE_OPTIONAL_HEADER64,
    pub sections: Vec<IMAGE_SECTION_HEADER>,
    /// File offset of the optional header, so the mapped copy can be patched.
    pub optional_offset: usize,
}

impl PeFile {
    pub fn parse(bytes: &[u8]) -> Result<Self, PeError> {
        let dos: IMAGE_DOS_HEADER = read(bytes, 0)?;
        if dos.e_magic != IMAGE_DOS_SIGNATURE {
            return Err(PeError::NotPe);
        }
        let nt_offset = usize::try_from(dos.e_lfanew).map_err(|_| PeError::NotPe)?;
        let signature: u32 = read(bytes, nt_offset)?;
        if signature != IMAGE_NT_SIGNATURE {
            return Err(PeError::NotPe);
        }
        let file_header: IMAGE_FILE_HEADER = read(bytes, nt_offset + 4)?;
        let machine = match file_header.Machine {
            IMAGE_FILE_MACHINE_AMD64 => Machine::Amd64,
            IMAGE_FILE_MACHINE_I386 => Machine::I386,
            other => return Err(PeError::WrongMachine(other)),
        };
        let optional_offset = nt_offset + 4 + size_of::<IMAGE_FILE_HEADER>();
        let magic: u16 = read(bytes, optional_offset)?;
        let optional = match (machine, magic) {
            (Machine::Amd64, IMAGE_NT_OPTIONAL_HDR64_MAGIC) => read(bytes, optional_offset)?,
            (Machine::I386, IMAGE_NT_OPTIONAL_HDR32_MAGIC) => widen(read(bytes, optional_offset)?),
            _ => return Err(PeError::BadMagic),
        };
        let sections_offset = optional_offset + file_header.SizeOfOptionalHeader as usize;
        let mut sections = Vec::with_capacity(file_header.NumberOfSections as usize);
        for i in 0..file_header.NumberOfSections as usize {
            sections.push(read(bytes, sections_offset + i * size_of::<IMAGE_SECTION_HEADER>())?);
        }
        // Keep the full NT headers type in view: its layout is signature, file header,
        // optional header, which the offsets above follow.
        const _: () = assert!(size_of::<IMAGE_NT_HEADERS64>() == 4 + size_of::<IMAGE_FILE_HEADER>() + size_of::<IMAGE_OPTIONAL_HEADER64>());
        Ok(Self { machine, file_header, optional, sections, optional_offset })
    }

    /// Offset in the file (and the mapped image) of the optional header's ImageBase,
    /// and its size in bytes.
    pub fn image_base_field(&self) -> (usize, usize) {
        match self.machine {
            Machine::Amd64 => (self.optional_offset + core::mem::offset_of!(IMAGE_OPTIONAL_HEADER64, ImageBase), 8),
            Machine::I386 => (self.optional_offset + core::mem::offset_of!(IMAGE_OPTIONAL_HEADER32, ImageBase), 4),
        }
    }

    /// Data directory `index`, or `None` if absent or empty.
    pub fn directory(&self, index: u16) -> Option<IMAGE_DATA_DIRECTORY> {
        let index = index as usize;
        if index >= self.optional.NumberOfRvaAndSizes as usize || index >= self.optional.DataDirectory.len() {
            return None;
        }
        let dir = self.optional.DataDirectory[index];
        (dir.VirtualAddress != 0 && dir.Size != 0).then_some(dir)
    }
}

/// A PE32 optional header as PE32+. BaseOfData has no PE32+ counterpart.
fn widen(h: IMAGE_OPTIONAL_HEADER32) -> IMAGE_OPTIONAL_HEADER64 {
    IMAGE_OPTIONAL_HEADER64 {
        Magic: h.Magic,
        MajorLinkerVersion: h.MajorLinkerVersion,
        MinorLinkerVersion: h.MinorLinkerVersion,
        SizeOfCode: h.SizeOfCode,
        SizeOfInitializedData: h.SizeOfInitializedData,
        SizeOfUninitializedData: h.SizeOfUninitializedData,
        AddressOfEntryPoint: h.AddressOfEntryPoint,
        BaseOfCode: h.BaseOfCode,
        ImageBase: h.ImageBase.into(),
        SectionAlignment: h.SectionAlignment,
        FileAlignment: h.FileAlignment,
        MajorOperatingSystemVersion: h.MajorOperatingSystemVersion,
        MinorOperatingSystemVersion: h.MinorOperatingSystemVersion,
        MajorImageVersion: h.MajorImageVersion,
        MinorImageVersion: h.MinorImageVersion,
        MajorSubsystemVersion: h.MajorSubsystemVersion,
        MinorSubsystemVersion: h.MinorSubsystemVersion,
        Win32VersionValue: h.Win32VersionValue,
        SizeOfImage: h.SizeOfImage,
        SizeOfHeaders: h.SizeOfHeaders,
        CheckSum: h.CheckSum,
        Subsystem: h.Subsystem,
        DllCharacteristics: h.DllCharacteristics,
        SizeOfStackReserve: h.SizeOfStackReserve.into(),
        SizeOfStackCommit: h.SizeOfStackCommit.into(),
        SizeOfHeapReserve: h.SizeOfHeapReserve.into(),
        SizeOfHeapCommit: h.SizeOfHeapCommit.into(),
        LoaderFlags: h.LoaderFlags,
        NumberOfRvaAndSizes: h.NumberOfRvaAndSizes,
        DataDirectory: h.DataDirectory,
    }
}
