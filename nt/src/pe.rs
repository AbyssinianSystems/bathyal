// SPDX-License-Identifier: GPL-3.0-or-later
//! PE file parsing: headers, sections, data directories.
//!
//! Structure layouts come from windows-sys (windows-rs metadata). Reads are unaligned
//! and bounds-checked against the file, since the file is untrusted input.

use alloc::vec::Vec;
use core::mem::size_of;
use core::ptr;

use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_DATA_DIRECTORY, IMAGE_FILE_HEADER, IMAGE_NT_HEADERS64, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_OPTIONAL_HEADER64,
    IMAGE_SECTION_HEADER,
};
use windows_sys::Win32::System::SystemServices::{IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_NT_SIGNATURE};

use windows_sys::Win32::System::SystemInformation::IMAGE_FILE_MACHINE_AMD64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    Truncated,
    NotPe,
    Not64Bit,
    WrongMachine(u16),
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

/// A parsed PE32+ file.
pub struct PeFile {
    pub file_header: IMAGE_FILE_HEADER,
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
        if file_header.Machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(PeError::WrongMachine(file_header.Machine));
        }
        let optional_offset = nt_offset + 4 + size_of::<IMAGE_FILE_HEADER>();
        let magic: u16 = read(bytes, optional_offset)?;
        if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
            return Err(PeError::Not64Bit);
        }
        let optional: IMAGE_OPTIONAL_HEADER64 = read(bytes, optional_offset)?;
        let sections_offset = optional_offset + file_header.SizeOfOptionalHeader as usize;
        let mut sections = Vec::with_capacity(file_header.NumberOfSections as usize);
        for i in 0..file_header.NumberOfSections as usize {
            sections.push(read(bytes, sections_offset + i * size_of::<IMAGE_SECTION_HEADER>())?);
        }
        // Keep the full NT headers type in view: its layout is signature, file header,
        // optional header, which the offsets above follow.
        const _: () = assert!(size_of::<IMAGE_NT_HEADERS64>() == 4 + size_of::<IMAGE_FILE_HEADER>() + size_of::<IMAGE_OPTIONAL_HEADER64>());
        Ok(Self { file_header, optional, sections, optional_offset })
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
