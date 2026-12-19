// SPDX-License-Identifier: GPL-3.0-or-later
//! Files and directories: Windows names resolved onto host paths, and the NT file
//! calls.
//!
//! Original. Names are relative to the process's working directory, with `\` or `/`
//! between components, as kernel32 passes them; drive letters, absolute paths and
//! the `\??\` namespace arrive with the C: drive prefix (M7). Each component is found
//! without regard to case, as on Windows: the exact name first, then a scan of its
//! directory. Share modes, timestamps and attributes other than directory and
//! archive are not kept.

// windows-sys spells the information classes as NT does (FileBasicInformation),
// and they are matched on as constants.
#![allow(non_upper_case_globals)]

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};

use platform::{Error, ErrorKind, FileInfo, HostFile, Platform, SyscallFrame};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileBasicInformation, FileDirectoryInformation, FileEndOfFileInformation, FilePositionInformation, FileRenameInformation,
    FileStandardInformation, FILE_BASIC_INFORMATION, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DIRECTORY_INFORMATION,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_POSITION_INFORMATION,
    FILE_RENAME_INFORMATION, FILE_STANDARD_INFORMATION, FILE_SUPERSEDE, FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Wdk::System::SystemServices::FILE_END_OF_FILE_INFORMATION;
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_DIRECTORY_NOT_EMPTY, STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY,
    STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS, STATUS_UNEXPECTED_IO_ERROR,
    UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY};
use windows_sys::Win32::System::WindowsProgramming::{FILE_CREATED, FILE_OPENED, FILE_OVERWRITTEN, FILE_SUPERSEDED};

use crate::handles::Object;
use crate::sync::Lock;
use crate::syscalls::Nt;

/// Access bits that allow reading or writing data: the specific right, the generic
/// one, GENERIC_ALL and MAXIMUM_ALLOWED.
const READ_ACCESS: u32 = 0x0000_0001 | 0x8000_0000 | 0x1000_0000 | 0x0200_0000;
const WRITE_ACCESS: u32 = 0x0000_0002 | 0x0000_0004 | 0x4000_0000 | 0x1000_0000 | 0x0200_0000;

pub struct File {
    pub host: HostFile,
    /// The host path it was opened by, for renames.
    pub path: String,
    pub read: bool,
    pub write: bool,
    pub position: AtomicU64,
}

pub struct Directory {
    pub path: String,
    scan: Lock<Scan>,
}

#[derive(Default)]
struct Scan {
    /// The listing, sorted as NTFS returns it, from the first query until a restart.
    entries: Option<Vec<(String, FileInfo)>>,
    pattern: Vec<char>,
    next: usize,
    returned: bool,
}

/// Where a Windows name leads on the host.
#[derive(Debug, PartialEq, Eq)]
pub struct Resolved {
    pub host: String,
    /// What is there, or `None` if the last component does not exist (its parent does).
    pub info: Option<FileInfo>,
}

/// A host failure as Windows reports it for a file call.
pub fn host_status<P: Platform>(platform: &P, what: &str, e: Error) -> NTSTATUS {
    match e.kind {
        ErrorKind::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        ErrorKind::AlreadyExists => STATUS_OBJECT_NAME_COLLISION,
        ErrorKind::NotADirectory => STATUS_OBJECT_PATH_NOT_FOUND,
        ErrorKind::IsADirectory => STATUS_FILE_IS_A_DIRECTORY,
        ErrorKind::DirectoryNotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        ErrorKind::PermissionDenied => STATUS_ACCESS_DENIED,
        ErrorKind::Other => {
            platform.log(format_args!("{what}: {e}"));
            STATUS_UNEXPECTED_IO_ERROR
        }
    }
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() { String::from(name) } else { alloc::format!("{parent}/{name}") }
}

fn upper(s: &str) -> Vec<char> {
    s.chars().flat_map(char::to_uppercase).collect()
}

/// Windows' `*` and `?` wildcards, without regard to case.
pub fn matches(pattern: &[char], name: &str) -> bool {
    let name = upper(name);
    let (mut p, mut n) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

/// Read a guest UNICODE_STRING.
///
/// # Safety
/// `s` must point to a valid UNICODE_STRING.
pub unsafe fn unicode(s: *const UNICODE_STRING) -> Vec<u16> {
    // SAFETY: caller contract.
    unsafe {
        let s = &*s;
        if s.Buffer.is_null() || s.Length == 0 {
            return Vec::new();
        }
        core::slice::from_raw_parts(s.Buffer, usize::from(s.Length) / 2).to_vec()
    }
}

impl<P: Platform> Nt<P> {
    /// Find a Windows name on the host.
    pub fn resolve(&self, name: &[u16]) -> Result<Resolved, NTSTATUS> {
        let name = String::from_utf16(name).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
        let name = name.strip_prefix("\\??\\").unwrap_or(&name);
        if name.contains(':') || name.starts_with('\\') || name.starts_with('/') {
            return Err(self.not_implemented(format_args!("file name {name:?}: drive letters and absolute paths arrive with the C: prefix (M7)")));
        }
        let mut parts: Vec<&str> = Vec::new();
        for part in name.split(['\\', '/']) {
            match part {
                "" | "." => {}
                ".." if parts.last().is_some_and(|p| *p != "..") => {
                    parts.pop();
                }
                _ => {
                    if part.chars().any(|c| (c as u32) < 0x20 || "<>\"|?*".contains(c)) {
                        return Err(STATUS_OBJECT_NAME_INVALID);
                    }
                    parts.push(part);
                }
            }
        }
        if parts.is_empty() {
            return Ok(Resolved { host: String::from("."), info: Some(self.platform.file_info(".").map_err(|e| host_status(self.platform, "resolve", e))?) });
        }
        let mut host = String::new();
        for (i, part) in parts.iter().enumerate() {
            let last = i == parts.len() - 1;
            let found = if *part == ".." {
                let path = join(&host, "..");
                self.platform.file_info(&path).ok().map(|info| (path, info))
            } else {
                self.find(&host, part)?
            };
            match found {
                Some((path, info)) if last => return Ok(Resolved { host: path, info: Some(info) }),
                Some((path, info)) if info.directory => host = path,
                None if last => return Ok(Resolved { host: join(&host, part), info: None }),
                _ => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
            }
        }
        unreachable!("the loop returns at the last component")
    }

    /// Find `name` in the host directory `parent`: exactly, then without regard to case.
    fn find(&self, parent: &str, name: &str) -> Result<Option<(String, FileInfo)>, NTSTATUS> {
        let exact = join(parent, name);
        match self.platform.file_info(&exact) {
            Ok(info) => return Ok(Some((exact, info))),
            Err(e) if e.kind == ErrorKind::NotFound => {}
            Err(e) if e.kind == ErrorKind::NotADirectory => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
            Err(e) => return Err(host_status(self.platform, "file_info", e)),
        }
        let dir = if parent.is_empty() { "." } else { parent };
        let entries = self.platform.read_dir(dir).map_err(|e| host_status(self.platform, "read_dir", e))?;
        let want = upper(name);
        Ok(entries.into_iter().find(|e| upper(&e.name) == want).map(|e| (join(parent, &e.name), e.info)))
    }

    /// The name an OBJECT_ATTRIBUTES gives, resolved.
    fn resolve_attributes(&self, attributes: u64) -> Result<Resolved, NTSTATUS> {
        if attributes == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // SAFETY: guest pointer; see the syscalls module note on validation.
        let (root, name) = unsafe {
            let oa = &*(attributes as *const OBJECT_ATTRIBUTES);
            if oa.ObjectName.is_null() {
                return Err(STATUS_OBJECT_NAME_INVALID);
            }
            (oa.RootDirectory, unicode(oa.ObjectName))
        };
        if !root.is_null() {
            return Err(self.not_implemented(format_args!("file name relative to a directory handle")));
        }
        self.resolve(&name)
    }

    fn open_host(&self, path: &str, write: bool, create_new: bool, truncate: bool) -> Result<HostFile, NTSTATUS> {
        self.platform.open_file(path, write, create_new, truncate).map_err(|e| host_status(self.platform, "open", e))
    }

    /// NtCreateFile(*FileHandle, DesiredAccess, ObjectAttributes, *IoStatusBlock,
    /// *AllocationSize, FileAttributes, ShareAccess, CreateDisposition, CreateOptions,
    /// EaBuffer, EaLength). Share access and file attributes are ignored.
    pub fn create_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (out, access, attributes, iosb, disposition, options) = (f.arg(0), f.arg(1) as u32, f.arg(2), f.arg(3), f.arg(7) as u32, f.arg(8) as u32);
        self.open(out, access, attributes, iosb, disposition, options)
    }

    /// NtOpenFile(*FileHandle, DesiredAccess, ObjectAttributes, *IoStatusBlock,
    /// ShareAccess, OpenOptions)
    pub fn open_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        self.open(f.arg(0), f.arg(1) as u32, f.arg(2), f.arg(3), FILE_OPEN, f.arg(5) as u32)
    }

    fn open(&mut self, out: u64, access: u32, attributes: u64, iosb: u64, disposition: u32, options: u32) -> Result<(), NTSTATUS> {
        let known = FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT;
        if options & !known != 0 {
            return Err(self.not_implemented(format_args!("NtCreateFile options {options:#x}")));
        }
        if out == 0 || iosb == 0 || disposition > FILE_OVERWRITE_IF {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (dir_only, file_only) = (options & FILE_DIRECTORY_FILE != 0, options & FILE_NON_DIRECTORY_FILE != 0);
        if dir_only && file_only {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (read, write) = (access & READ_ACCESS != 0, access & WRITE_ACCESS != 0);
        let target = self.resolve_attributes(attributes)?;
        let (object, information) = match target.info {
            Some(_) if disposition == FILE_CREATE => return Err(STATUS_OBJECT_NAME_COLLISION),
            Some(info) if info.directory => {
                if file_only {
                    return Err(STATUS_FILE_IS_A_DIRECTORY);
                }
                if disposition != FILE_OPEN && disposition != FILE_OPEN_IF {
                    return Err(self.not_implemented(format_args!("overwriting a directory")));
                }
                (self.directory(target.host), FILE_OPENED)
            }
            Some(_) => {
                if dir_only {
                    return Err(STATUS_NOT_A_DIRECTORY);
                }
                let (truncate, information) = match disposition {
                    FILE_OPEN | FILE_OPEN_IF => (false, FILE_OPENED),
                    FILE_SUPERSEDE => (true, FILE_SUPERSEDED),
                    _ => (true, FILE_OVERWRITTEN),
                };
                let host = self.open_host(&target.host, write || truncate, false, truncate)?;
                (self.file(host, target.host, read, write), information)
            }
            None if dir_only => {
                if disposition != FILE_CREATE && disposition != FILE_OPEN_IF {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                self.platform.create_dir(&target.host).map_err(|e| host_status(self.platform, "create_dir", e))?;
                (self.directory(target.host), FILE_CREATED)
            }
            None => {
                if disposition == FILE_OPEN || disposition == FILE_OVERWRITE {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                let host = self.open_host(&target.host, true, true, false)?;
                (self.file(host, target.host, read, write), FILE_CREATED)
            }
        };
        let handle = self.handles.insert(object);
        // SAFETY: guest pointers; see the syscalls module note on validation.
        unsafe {
            *(out as *mut u64) = handle;
            crate::syscalls::complete(iosb, STATUS_SUCCESS, information as usize);
        }
        Ok(())
    }

    fn file(&self, host: HostFile, path: String, read: bool, write: bool) -> Object {
        Object::File(Arc::new(File { host, path, read, write, position: AtomicU64::new(0) }))
    }

    fn directory(&self, path: String) -> Object {
        Object::Directory(Arc::new(Directory { path, scan: Lock::new(Scan::default()) }))
    }

    pub fn file_object(&self, handle: u64) -> Result<Arc<File>, NTSTATUS> {
        match self.handles.get(handle) {
            Some(Object::File(file)) => Ok(file),
            Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => Err(STATUS_INVALID_HANDLE),
        }
    }

    /// Read into a guest buffer at the file's position, or at `offset`, moving the
    /// position past what was read.
    pub fn read_file_object(&self, file: &File, buffer: u64, length: usize, offset: Option<u64>, iosb: u64) -> NTSTATUS {
        if !file.read {
            return STATUS_ACCESS_DENIED;
        }
        let start = offset.unwrap_or_else(|| file.position.load(Ordering::Relaxed));
        // SAFETY: guest pointer and length; see the syscalls module note on validation.
        let buf = unsafe { crate::syscalls::guest_slice_mut(buffer, length) };
        let mut done = 0;
        while done < buf.len() {
            match self.platform.read_at(file.host, start + done as u64, &mut buf[done..]) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) => return host_status(self.platform, "read", e),
            }
        }
        file.position.store(start + done as u64, Ordering::Relaxed);
        let status = if done == 0 && length != 0 { STATUS_END_OF_FILE } else { STATUS_SUCCESS };
        // SAFETY: as above.
        unsafe { crate::syscalls::complete(iosb, status, done) };
        status
    }

    /// Write a guest buffer at the file's position, or at `offset`, moving the
    /// position past what was written.
    pub fn write_file_object(&self, file: &File, bytes: &[u8], offset: Option<u64>, iosb: u64) -> NTSTATUS {
        if !file.write {
            return STATUS_ACCESS_DENIED;
        }
        let start = offset.unwrap_or_else(|| file.position.load(Ordering::Relaxed));
        let mut done = 0;
        while done < bytes.len() {
            match self.platform.write_at(file.host, start + done as u64, &bytes[done..]) {
                Ok(n) => done += n,
                Err(e) => return host_status(self.platform, "write", e),
            }
        }
        file.position.store(start + done as u64, Ordering::Relaxed);
        // SAFETY: guest pointer; see the syscalls module note on validation.
        unsafe { crate::syscalls::complete(iosb, STATUS_SUCCESS, done) };
        STATUS_SUCCESS
    }

    /// NtQueryInformationFile(FileHandle, *IoStatusBlock, FileInformation, Length,
    /// FileInformationClass): basic, standard and position information.
    pub fn query_information_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, iosb, info, length, class) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3) as usize, f.arg(4) as i32);
        let object = self.handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let (file, directory) = match &object {
            Object::File(file) => (Some(file.clone()), false),
            Object::Directory(_) => (None, true),
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        let size = match &file {
            Some(file) => self.platform.file_size(file.host).map_err(|e| host_status(self.platform, "size", e))?,
            None => 0,
        };
        let written = match class {
            FileBasicInformation => {
                let attributes = if directory { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_ARCHIVE };
                // SAFETY: guest buffer, length checked by put.
                unsafe { put(info, length, FILE_BASIC_INFORMATION { FileAttributes: attributes, ..core::mem::zeroed() })? }
            }
            FileStandardInformation => {
                let standard = FILE_STANDARD_INFORMATION {
                    AllocationSize: size as i64,
                    EndOfFile: size as i64,
                    NumberOfLinks: 1,
                    DeletePending: 0,
                    Directory: u8::from(directory),
                };
                // SAFETY: as above.
                unsafe { put(info, length, standard)? }
            }
            FilePositionInformation => {
                let position = file.map_or(0, |f| f.position.load(Ordering::Relaxed));
                // SAFETY: as above.
                unsafe { put(info, length, FILE_POSITION_INFORMATION { CurrentByteOffset: position as i64 })? }
            }
            _ => return Err(self.not_implemented(format_args!("NtQueryInformationFile class {class}"))),
        };
        // SAFETY: guest pointer; see the syscalls module note on validation.
        unsafe { crate::syscalls::complete(iosb, STATUS_SUCCESS, written) };
        Ok(())
    }

    /// NtSetInformationFile(FileHandle, *IoStatusBlock, FileInformation, Length,
    /// FileInformationClass): position, end of file and rename.
    pub fn set_information_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, iosb, info, length, class) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3) as usize, f.arg(4) as i32);
        if info == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        match class {
            FilePositionInformation => {
                let file = self.file_object(handle)?;
                // SAFETY: guest buffer, length checked by get.
                let position = unsafe { get::<FILE_POSITION_INFORMATION>(info, length)? }.CurrentByteOffset;
                if position < 0 {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                file.position.store(position as u64, Ordering::Relaxed);
            }
            FileEndOfFileInformation => {
                let file = self.file_object(handle)?;
                if !file.write {
                    return Err(STATUS_ACCESS_DENIED);
                }
                // SAFETY: as above.
                let end = unsafe { get::<FILE_END_OF_FILE_INFORMATION>(info, length)? }.EndOfFile;
                let end = u64::try_from(end).map_err(|_| STATUS_INVALID_PARAMETER)?;
                self.platform.set_file_size(file.host, end).map_err(|e| host_status(self.platform, "set size", e))?;
            }
            FileRenameInformation => self.rename(handle, info, length)?,
            _ => return Err(self.not_implemented(format_args!("NtSetInformationFile class {class}"))),
        }
        // SAFETY: guest pointer; see the syscalls module note on validation.
        unsafe { crate::syscalls::complete(iosb, STATUS_SUCCESS, 0) };
        Ok(())
    }

    fn rename(&mut self, handle: u64, info: u64, length: usize) -> Result<(), NTSTATUS> {
        let from = match self.handles.get(handle) {
            Some(Object::File(file)) => file.path.clone(),
            Some(Object::Directory(dir)) => dir.path.clone(),
            Some(_) => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        let name_offset = offset_of!(FILE_RENAME_INFORMATION, FileName);
        if length < name_offset {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        // SAFETY: guest buffer of `length` bytes; see the syscalls module note.
        let (replace, root, name) = unsafe {
            let r = &*(info as *const FILE_RENAME_INFORMATION);
            let bytes = (r.FileNameLength as usize).min(length - name_offset);
            let name = core::slice::from_raw_parts((info as usize + name_offset) as *const u16, bytes / 2).to_vec();
            (r.Anonymous.ReplaceIfExists != 0, r.RootDirectory, name)
        };
        if !root.is_null() {
            return Err(self.not_implemented(format_args!("rename relative to a directory handle")));
        }
        let to = self.resolve(&name)?;
        if to.info.is_some() && !replace {
            return Err(STATUS_OBJECT_NAME_COLLISION);
        }
        self.platform.rename(&from, &to.host, replace).map_err(|e| host_status(self.platform, "rename", e))
    }

    /// NtDeleteFile(ObjectAttributes): a file, or an empty directory.
    pub fn delete_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let target = self.resolve_attributes(f.arg(0))?;
        let info = target.info.ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        let result = if info.directory { self.platform.remove_dir(&target.host) } else { self.platform.remove_file(&target.host) };
        result.map_err(|e| host_status(self.platform, "delete", e))
    }

    /// NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock,
    /// FileInformation, Length, FileInformationClass, ReturnSingleEntry, FileName,
    /// RestartScan): FileDirectoryInformation, one entry per call.
    pub fn query_directory_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, event, apc, iosb, info, length, class, pattern, restart) =
            (f.arg(0), f.arg(1), f.arg(2), f.arg(4), f.arg(5), f.arg(6) as usize, f.arg(7) as i32, f.arg(9), f.arg(10) as u8 != 0);
        if event != 0 || apc != 0 {
            return Err(self.not_implemented(format_args!("NtQueryDirectoryFile with event or APC")));
        }
        if class != FileDirectoryInformation {
            return Err(self.not_implemented(format_args!("NtQueryDirectoryFile class {class}")));
        }
        let dir = match self.handles.get(handle) {
            Some(Object::Directory(dir)) => dir,
            Some(_) => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        let mut scan = dir.scan.lock(self.platform);
        if scan.entries.is_none() || restart {
            let mut entries = self.platform.read_dir(&dir.path).map_err(|e| host_status(self.platform, "read_dir", e))?;
            // NTFS order: by upcased name, after "." and "..".
            entries.sort_by_cached_key(|e| upper(&e.name));
            let dot = FileInfo { directory: true, size: 0 };
            let mut list = alloc::vec![(String::from("."), dot), (String::from(".."), dot)];
            list.extend(entries.into_iter().map(|e| (e.name, e.info)));
            let wanted = if pattern == 0 {
                alloc::vec!['*']
            } else {
                // SAFETY: guest UNICODE_STRING; see the syscalls module note.
                let text = String::from_utf16_lossy(&unsafe { unicode(pattern as *const UNICODE_STRING) });
                // kernel32 asks for "*.*" meaning every name, dotted or not.
                if text == "*.*" || text.is_empty() { alloc::vec!['*'] } else { upper(&text) }
            };
            *scan = Scan { entries: Some(list), pattern: wanted, next: 0, returned: false };
        }
        let entries = scan.entries.as_ref().expect("filled above");
        let Some(index) = (scan.next..entries.len()).find(|&i| matches(&scan.pattern, &entries[i].0)) else {
            scan.next = entries.len();
            return Err(if scan.returned { STATUS_NO_MORE_FILES } else { STATUS_NO_SUCH_FILE });
        };
        let (name, entry) = &entries[index];
        let name: Vec<u16> = name.encode_utf16().collect();
        let name_offset = offset_of!(FILE_DIRECTORY_INFORMATION, FileName);
        let needed = name_offset + 2 * name.len();
        if length < needed {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        let record = FILE_DIRECTORY_INFORMATION {
            NextEntryOffset: 0,
            FileIndex: 0,
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            EndOfFile: entry.size as i64,
            AllocationSize: entry.size as i64,
            FileAttributes: if entry.directory { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_ARCHIVE },
            FileNameLength: 2 * name.len() as u32,
            FileName: [0],
        };
        // SAFETY: guest buffer of `length` >= `needed` bytes; see the syscalls module note.
        unsafe {
            core::ptr::copy_nonoverlapping(&record as *const _ as *const u8, info as *mut u8, name_offset);
            core::ptr::copy_nonoverlapping(name.as_ptr(), (info as usize + name_offset) as *mut u16, name.len());
            crate::syscalls::complete(iosb, STATUS_SUCCESS, needed);
        }
        scan.next = index + 1;
        scan.returned = true;
        Ok(())
    }
}

/// Write `value` into a guest buffer of `length` bytes; returns its size.
///
/// # Safety
/// `buffer` must be writable for `length` bytes.
unsafe fn put<T>(buffer: u64, length: usize, value: T) -> Result<usize, NTSTATUS> {
    if buffer == 0 || length < size_of::<T>() {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    // SAFETY: caller contract; length checked.
    unsafe { core::ptr::write_unaligned(buffer as *mut T, value) };
    Ok(size_of::<T>())
}

/// Read a `T` from a guest buffer of `length` bytes.
///
/// # Safety
/// `buffer` must be readable for `length` bytes.
unsafe fn get<T>(buffer: u64, length: usize) -> Result<T, NTSTATUS> {
    if length < size_of::<T>() {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    // SAFETY: caller contract; length checked.
    Ok(unsafe { core::ptr::read_unaligned(buffer as *const T) })
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use platform::{FileInfo, Platform};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE_IF};
    use windows_sys::Win32::Foundation::{
        NTSTATUS, STATUS_FILE_IS_A_DIRECTORY, STATUS_NOT_IMPLEMENTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID,
        STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SUCCESS, UNICODE_STRING,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    use windows_sys::Win32::System::WindowsProgramming::{FILE_CREATED, FILE_OPENED, FILE_OVERWRITTEN};

    use super::{matches, Resolved};
    use crate::handles::Handles;
    use crate::syscalls::Nt;
    use crate::test_support::{Call, MockPlatform, Node};

    fn nt() -> (Nt<MockPlatform>, &'static MockPlatform) {
        let platform: &'static MockPlatform = Box::leak(Box::default());
        platform.add("Docs", Node::Dir);
        platform.add("Docs/Report.TXT", Node::File(b"data".to_vec()));
        (Nt::new(platform, Handles::default(), crate::vm::AddressSpace::new(platform.page_size())), platform)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn resolve(nt: &Nt<MockPlatform>, name: &str) -> Result<Resolved, NTSTATUS> {
        nt.resolve(&wide(name))
    }

    /// NtCreateFile on `name`; the status and the I/O status block's Information.
    fn create(nt: &mut Nt<MockPlatform>, name: &str, disposition: u32, options: u32) -> (NTSTATUS, usize) {
        let text = wide(name);
        let us = UNICODE_STRING { Length: 2 * text.len() as u16, MaximumLength: 2 * text.len() as u16, Buffer: text.as_ptr().cast_mut() };
        let oa = OBJECT_ATTRIBUTES { Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32, ObjectName: &us, ..unsafe { core::mem::zeroed() } };
        let mut handle = 0u64;
        let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
        let args = vec![&mut handle as *mut _ as u64, 0xc000_0000, &oa as *const _ as u64, &mut iosb as *mut _ as u64, 0, 0, 0, disposition as u64, options as u64];
        let status = crate::syscalls::tests_status(nt.create_file(&Call { args, ..Call::default() }));
        (status, iosb.Information)
    }

    #[test]
    fn names_resolve_without_regard_to_case() {
        let (nt, _) = nt();
        let file = FileInfo { directory: false, size: 4 };
        assert_eq!(resolve(&nt, "docs\\report.txt"), Ok(Resolved { host: String::from("Docs/Report.TXT"), info: Some(file) }));
        assert_eq!(resolve(&nt, "DOCS/./x/../Report.txt").unwrap().host, "Docs/Report.TXT");
        assert_eq!(resolve(&nt, "docs\\new.txt"), Ok(Resolved { host: String::from("Docs/new.txt"), info: None }));
        assert_eq!(resolve(&nt, "nodir\\x.txt"), Err(STATUS_OBJECT_PATH_NOT_FOUND));
        assert_eq!(resolve(&nt, "docs\\report.txt\\x"), Err(STATUS_OBJECT_PATH_NOT_FOUND));
        assert_eq!(resolve(&nt, "a|b"), Err(STATUS_OBJECT_NAME_INVALID));
        assert_eq!(resolve(&nt, "C:\\x"), Err(STATUS_NOT_IMPLEMENTED));
    }

    #[test]
    fn dispositions_follow_what_exists() {
        let (mut nt, platform) = nt();
        assert_eq!(create(&mut nt, "docs\\REPORT.txt", FILE_CREATE, 0).0, STATUS_OBJECT_NAME_COLLISION);
        assert_eq!(create(&mut nt, "docs\\report.txt", FILE_OPEN_IF, 0), (STATUS_SUCCESS, FILE_OPENED as usize));
        assert_eq!(create(&mut nt, "docs\\report.txt", FILE_OVERWRITE_IF, 0), (STATUS_SUCCESS, FILE_OVERWRITTEN as usize));
        assert_eq!(platform.contents("Docs/Report.TXT"), Some(Node::File(Vec::new())), "overwritten in place, original case kept");
        assert_eq!(create(&mut nt, "docs\\missing.txt", FILE_OPEN, 0).0, STATUS_OBJECT_NAME_NOT_FOUND);
        assert_eq!(create(&mut nt, "docs\\new.txt", FILE_OVERWRITE_IF, 0), (STATUS_SUCCESS, FILE_CREATED as usize));
        assert_eq!(create(&mut nt, "docs", FILE_OPEN, FILE_NON_DIRECTORY_FILE).0, STATUS_FILE_IS_A_DIRECTORY);
        assert_eq!(create(&mut nt, "docs\\sub", FILE_CREATE, FILE_DIRECTORY_FILE), (STATUS_SUCCESS, FILE_CREATED as usize));
        assert_eq!(platform.contents("Docs/sub"), Some(Node::Dir));
    }

    fn m(p: &str, n: &str) -> bool {
        matches(&super::upper(p), n)
    }

    #[test]
    fn wildcards_match_without_regard_to_case() {
        assert!(m("*", "anything") && m("*", "."));
        assert!(m("*.txt", "b.TXT") && !m("*.txt", "a.dat") && !m("*.txt", "."));
        assert!(m("?.dat", "a.dat") && !m("?.dat", "ab.dat"));
        assert!(m("a*b*c", "aXXbYYc") && !m("a*b*c", "aXXbYY"));
        assert!(m("ABC", "abc") && !m("abc", "abcd"));
    }
}
