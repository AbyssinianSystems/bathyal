// SPDX-License-Identifier: GPL-3.0-or-later
//! Files and directories: Windows names resolved onto host paths, and the NT file
//! calls.
//!
//! Original. Names are `\??\C:\...`, as kernel32 makes them from full paths, or
//! relative ones; both lead from the host working directory, which is the root of
//! drive C: until the C: drive prefix (M7). Components are separated by `\` or `/`,
//! and `..` stops at the root. Each component is found without regard to case, as on
//! Windows: the exact name first, then a scan of its directory. Times are the host's;
//! the last access and last write times can be set. Of the attributes only read-only
//! is kept. Share modes are not kept. Byte-range locks are kept per file object and checked
//! against each other and against reads and writes, as Windows does. A file opened
//! with FILE_DELETE_ON_CLOSE goes when its last handle closes, or when the process
//! exits.

// windows-sys spells the information classes as NT does (FileBasicInformation),
// and they are matched on as constants.
#![allow(non_upper_case_globals)]

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};

use platform::{Error, ErrorKind, FileInfo, FileTarget, FileTimes, HostFile, Platform, StdStream, StreamKind, SyscallFrame};
use windows_sys::Wdk::Storage::FileSystem::{FileFsDeviceInformation, FileFsVolumeInformation, FileInternalInformation, FILE_INTERNAL_INFORMATION};
use windows_sys::Wdk::System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_FS_VOLUME_INFORMATION};
use windows_sys::Win32::Foundation::{STATUS_FILE_LOCK_CONFLICT, STATUS_LOCK_NOT_GRANTED, STATUS_RANGE_NOT_LOCKED};
use windows_sys::Win32::Storage::FileSystem::FILE_DEVICE_DISK;
use windows_sys::Win32::System::Ioctl::{FILE_DEVICE_CONSOLE, FILE_DEVICE_NAMED_PIPE, FILE_DEVICE_NULL};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileBasicInformation, FileDirectoryInformation, FileEndOfFileInformation, FilePositionInformation, FileRenameInformation,
    FileStandardInformation, FILE_BASIC_INFORMATION, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DIRECTORY_INFORMATION,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_POSITION_INFORMATION,
    FILE_RENAME_INFORMATION, FILE_STANDARD_INFORMATION, FILE_SUPERSEDE, FILE_SYNCHRONOUS_IO_ALERT, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_DELETE_ON_CLOSE, FILE_NO_INTERMEDIATE_BUFFERING, FILE_RANDOM_ACCESS, FILE_SEQUENTIAL_ONLY, FILE_WRITE_THROUGH,
};
use windows_sys::Wdk::System::SystemServices::FILE_END_OF_FILE_INFORMATION;
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_CANNOT_DELETE, STATUS_DELETE_PENDING, STATUS_DIRECTORY_NOT_EMPTY, STATUS_END_OF_FILE,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY,
    STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS, STATUS_UNEXPECTED_IO_ERROR,
    UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_TEMPORARY};
use windows_sys::Win32::System::WindowsProgramming::{FILE_CREATED, FILE_OPENED, FILE_OVERWRITTEN, FILE_SUPERSEDED};

use crate::abi;
use crate::guest;
use crate::handles::Object;
use crate::sync::Lock;
use crate::syscalls::Nt;

/// Access bits that allow reading or writing data: the specific right, the generic
/// one, GENERIC_ALL and MAXIMUM_ALLOWED.
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const READ_ACCESS: u32 = 0x0000_0001 | 0x8000_0000 | 0x1000_0000 | MAXIMUM_ALLOWED;
const WRITE_ACCESS: u32 = 0x0000_0002 | 0x0000_0004 | 0x4000_0000 | 0x1000_0000 | MAXIMUM_ALLOWED;
/// The same for changing times and attributes (FILE_WRITE_ATTRIBUTES).
const WRITE_ATTRIBUTES_ACCESS: u32 = 0x0000_0100 | 0x4000_0000 | 0x1000_0000 | MAXIMUM_ALLOWED;
/// Access that allows deleting: DELETE, GENERIC_ALL or MAXIMUM_ALLOWED.
const DELETE_ACCESS: u32 = 0x0001_0000 | 0x1000_0000 | MAXIMUM_ALLOWED;

pub struct File {
    pub host: HostFile,
    pub id: FileId,
    pub delete_on_close: bool,
    /// The host path it was opened by, for renames.
    pub path: String,
    pub read: bool,
    pub write: bool,
    pub write_attributes: bool,
    pub position: AtomicU64,
}

/// Which file it is, whatever its name: volume and file number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId(u64, u64);

impl From<FileInfo> for FileId {
    fn from(info: FileInfo) -> Self {
        Self(info.volume, info.id)
    }
}

/// A file to delete when its last handle closes.
#[derive(Debug)]
pub struct DeleteOnClose {
    id: FileId,
    /// The host path it has now: renames change it.
    path: String,
    /// The handle that asked has closed, so the file can no longer be opened.
    pending: bool,
}

/// A byte-range lock held through one file object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteLock {
    /// The host path of the locked file.
    pub path: String,
    /// The file object holding it.
    pub owner: usize,
    pub offset: u64,
    pub length: u64,
    pub exclusive: bool,
}

impl ByteLock {
    fn overlaps(&self, path: &str, offset: u64, length: u64) -> bool {
        self.path == path && length != 0 && self.length != 0 && offset < self.offset.saturating_add(self.length) && self.offset < offset.saturating_add(length)
    }
}

pub struct Directory {
    pub path: String,
    pub write_attributes: bool,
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

/// Unix nanoseconds as a FILETIME (100 ns units since 1601).
fn filetime(ns: i64) -> i64 {
    ns.div_euclid(100) + crate::abi::UNIX_EPOCH_AS_FILETIME as i64
}

/// A FILETIME in Unix nanoseconds, if they can hold it (years 1677 to 2262).
fn unix_ns(ticks: i64) -> Option<i64> {
    ticks.checked_sub(crate::abi::UNIX_EPOCH_AS_FILETIME as i64)?.checked_mul(100)
}

/// The attributes Bathyal reports for a file or directory.
fn file_attributes(info: &FileInfo) -> u32 {
    let kind = if info.directory { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_ARCHIVE };
    if info.read_only { kind | FILE_ATTRIBUTE_READONLY } else { kind }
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

/// Read the guest UNICODE_STRING at `addr`.
pub fn unicode<P: Platform + ?Sized>(platform: &P, addr: u64) -> Result<Vec<u16>, NTSTATUS> {
    let s: UNICODE_STRING = guest::read(platform, addr)?;
    if s.Buffer.is_null() || s.Length == 0 {
        return Ok(Vec::new());
    }
    guest::read_u16s(platform, s.Buffer as u64, usize::from(s.Length) / 2)
}

impl<P: Platform> Nt<P> {
    /// NtFlushBuffersFile(FileHandle, *IoStatusBlock)
    pub fn flush_buffers_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, iosb) = (f.arg(0), f.arg(1));
        let file = match self.handles.get(handle) {
            Some(Object::File(file)) => file,
            // Standard streams are written through as they are written.
            Some(Object::Std(_)) => {
                crate::syscalls::complete_ok(self.platform, iosb)?;
                return Ok(());
            }
            Some(_) => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        if !file.write {
            return Err(STATUS_ACCESS_DENIED);
        }
        self.platform.flush_file(file.host).map_err(|e| host_status(self.platform, "flush", e))?;
        crate::syscalls::complete_ok(self.platform, iosb)?;
        Ok(())
    }

    /// NtLockFile(FileHandle, Event, ApcRoutine, ApcContext, *IoStatusBlock,
    /// *ByteOffset, *Length, Key, FailImmediately, ExclusiveLock). Windows' rules: an
    /// exclusive lock may not overlap any other lock, a shared one may not overlap an
    /// exclusive lock held through another file object. Zero-length locks never
    /// conflict. A conflict is STATUS_LOCK_NOT_GRANTED; a caller that may wait
    /// (FailImmediately FALSE) waits in `Shared` and tries again.
    pub fn lock_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, event, apc, iosb, offset, length, exclusive) =
            (f.arg(0), f.arg(1), f.arg(2), f.arg(4), f.arg(5), f.arg(6), f.arg(9) as u8 != 0);
        if event != 0 || apc != 0 {
            return Err(self.not_implemented(format_args!("NtLockFile with event or APC")));
        }
        let file = self.file_object(handle)?;
        let (offset, length) = self.range(offset, length)?;
        let owner = Arc::as_ptr(&file) as usize;
        let conflict = self.locks.iter().any(|l| l.overlaps(&file.path, offset, length) && (exclusive || (l.exclusive && l.owner != owner)));
        if conflict {
            return Err(STATUS_LOCK_NOT_GRANTED);
        }
        self.locks.push(ByteLock { path: file.path.clone(), owner, offset, length, exclusive });
        crate::syscalls::complete_ok(self.platform, iosb)?;
        Ok(())
    }

    /// NtUnlockFile(FileHandle, *IoStatusBlock, *ByteOffset, *Length, Key): release
    /// a lock this file object holds over exactly that range.
    pub fn unlock_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, iosb, offset, length) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3));
        let file = self.file_object(handle)?;
        let (offset, length) = self.range(offset, length)?;
        let owner = Arc::as_ptr(&file) as usize;
        // A range locked both exclusive and shared takes two unlocks; the exclusive
        // lock goes first.
        let mine = |l: &&ByteLock| l.owner == owner && l.offset == offset && l.length == length;
        let index = self.locks.iter().position(|l| mine(&l) && l.exclusive).or_else(|| self.locks.iter().position(|l| mine(&l)));
        let Some(index) = index else { return Err(STATUS_RANGE_NOT_LOCKED) };
        self.locks.remove(index);
        self.signal_unlock();
        crate::syscalls::complete_ok(self.platform, iosb)?;
        Ok(())
    }

    /// Drop every lock a closing file object holds.
    pub fn release_locks(&mut self, file: &File) {
        let owner = file as *const File as usize;
        let before = self.locks.len();
        self.locks.retain(|l| l.owner != owner);
        if self.locks.len() != before {
            self.signal_unlock();
        }
    }

    /// Whether reading or writing `length` bytes at `offset` through `file` runs into
    /// a lock, as Windows checks it: a read conflicts with another file object's
    /// exclusive lock, a write also with any shared lock, the writer's own included.
    fn lock_conflict(&self, file: &File, offset: u64, length: u64, write: bool) -> bool {
        let owner = file as *const File as usize;
        self.locks.iter().any(|l| l.overlaps(&file.path, offset, length) && ((l.exclusive && l.owner != owner) || (write && !l.exclusive)))
    }

    fn range(&self, offset: u64, length: u64) -> Result<(u64, u64), NTSTATUS> {
        if offset == 0 || length == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (o, l): (i64, i64) = (guest::read(self.platform, offset)?, guest::read(self.platform, length)?);
        if o < 0 || l < 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok((o as u64, l as u64))
    }

    /// NtQueryVolumeInformationFile(FileHandle, *IoStatusBlock, *FsInformation,
    /// Length, FsInformationClass). FileFsDeviceInformation only: what kind of
    /// device the handle is on, which GetFileType reports.
    pub fn query_volume_information_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, iosb, info, length, class) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3) as usize, f.arg(4) as i32);
        if class == FileFsVolumeInformation {
            let volume = self.host_info(&self.handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?)?.volume;
            // Only the serial number means anything: no creation time and no label.
            let written = put(
                self.platform,
                info,
                length,
                FILE_FS_VOLUME_INFORMATION { VolumeSerialNumber: (volume ^ (volume >> 32)) as u32, ..Default::default() },
            )?;
            return status_result(crate::syscalls::complete(self.platform, iosb, STATUS_SUCCESS, written));
        }
        if class != FileFsDeviceInformation {
            return Err(self.not_implemented(format_args!("NtQueryVolumeInformationFile class {class}")));
        }
        let device = match self.handles.get(handle) {
            Some(Object::Std(stream)) => match self.platform.std_kind(stream) {
                StreamKind::Console => FILE_DEVICE_CONSOLE,
                StreamKind::Pipe => FILE_DEVICE_NAMED_PIPE,
                StreamKind::File => FILE_DEVICE_DISK,
                StreamKind::Other => FILE_DEVICE_NULL,
            },
            Some(Object::File(_) | Object::Directory(_)) => FILE_DEVICE_DISK,
            Some(_) => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        let size = size_of::<FILE_FS_DEVICE_INFORMATION>();
        if length < size {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        guest::write(self.platform, info, FILE_FS_DEVICE_INFORMATION { DeviceType: device, Characteristics: 0 })?;
        status_result(crate::syscalls::complete(self.platform, iosb, STATUS_SUCCESS, size))
    }

    /// What the host knows about an open file or directory.
    fn host_info(&self, object: &Object) -> Result<FileInfo, NTSTATUS> {
        let found = match object {
            Object::File(file) => self.platform.handle_info(file.host),
            Object::Directory(dir) => self.platform.file_info(&dir.path),
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        found.map_err(|e| host_status(self.platform, "file information", e))
    }

    /// Find a Windows name on the host.
    pub fn resolve(&self, name: &[u16]) -> Result<Resolved, NTSTATUS> {
        let name = String::from_utf16(name).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
        let name = Self::drive_relative(&name)?;
        if name.starts_with("\\\\") || name.starts_with("//") {
            return Err(self.not_implemented(format_args!("UNC name {name:?}")));
        }
        // After the drive, a colon names a stream ("file:stream"); a component that
        // is only a stream name, such as ":memory:", is invalid.
        if name.split(['\\', '/']).any(|c| c.starts_with(':')) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        if name.contains(':') {
            return Err(self.not_implemented(format_args!("file name {name:?}: alternate data streams")));
        }
        let mut parts: Vec<&str> = Vec::new();
        for part in name.split(['\\', '/']) {
            match part {
                "" | "." => {}
                // The root's parent is the root.
                ".." => {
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
            let found = self.find(&host, part)?;
            match found {
                Some((path, info)) if last && self.delete_pending(&path, info.into()) => return Err(STATUS_DELETE_PENDING),
                Some((path, info)) if last => return Ok(Resolved { host: path, info: Some(info) }),
                Some((path, info)) if info.directory => host = path,
                None if last => return Ok(Resolved { host: join(&host, part), info: None }),
                _ => return Err(STATUS_OBJECT_PATH_NOT_FOUND),
            }
        }
        unreachable!("the loop returns at the last component")
    }

    /// The part of a name after `\??\C:`, or a relative name as it is. Other drives
    /// do not exist.
    fn drive_relative(name: &str) -> Result<&str, NTSTATUS> {
        let Some(rest) = name.strip_prefix("\\??\\") else { return Ok(name) };
        let drive = abi::DRIVE_ROOT.as_bytes()[0];
        match rest.as_bytes() {
            [d, b':', ..] if d.eq_ignore_ascii_case(&drive) => Ok(&rest[2..]),
            [_, b':', ..] => Err(STATUS_OBJECT_PATH_NOT_FOUND),
            _ => Err(STATUS_OBJECT_NAME_INVALID),
        }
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
        let oa: OBJECT_ATTRIBUTES = guest::read(self.platform, attributes)?;
        if oa.ObjectName.is_null() {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let (root, name) = (oa.RootDirectory, unicode(self.platform, oa.ObjectName as u64)?);
        if !root.is_null() {
            return Err(self.not_implemented(format_args!("file name relative to a directory handle")));
        }
        self.resolve(&name)
    }

    /// The console stream that `CONIN$` or `CONOUT$` opens, which kernel32 asks for in
    /// capitals and without a drive. None for any other name.
    fn console_named(&self, attributes: u64) -> Result<Option<StdStream>, NTSTATUS> {
        if attributes == 0 {
            return Ok(None);
        }
        let oa: OBJECT_ATTRIBUTES = guest::read(self.platform, attributes)?;
        if oa.ObjectName.is_null() {
            return Ok(None);
        }
        let name = String::from_utf16_lossy(&unicode(self.platform, oa.ObjectName as u64)?);
        let streams: &[StdStream] = match name.as_str() {
            "\\??\\CONIN$" => &[StdStream::Input],
            // Output may go to a file while errors go to the screen, or the reverse.
            "\\??\\CONOUT$" => &[StdStream::Output, StdStream::Error],
            _ => return Ok(None),
        };
        match streams.iter().find(|&&s| self.platform.std_is_console(s)) {
            Some(&stream) => Ok(Some(stream)),
            None => Err(STATUS_INVALID_HANDLE),
        }
    }

    fn open_host(&self, path: &str, write: bool, create_new: bool, truncate: bool) -> Result<HostFile, NTSTATUS> {
        self.platform.open_file(path, write, create_new, truncate).map_err(|e| host_status(self.platform, "open", e))
    }

    /// NtCreateFile(*FileHandle, DesiredAccess, ObjectAttributes, *IoStatusBlock,
    /// *AllocationSize, FileAttributes, ShareAccess, CreateDisposition, CreateOptions,
    /// EaBuffer, EaLength). Share access is ignored.
    pub fn create_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (out, access, attributes, iosb, disposition, options) = (f.arg(0), f.arg(1) as u32, f.arg(2), f.arg(3), f.arg(7) as u32, f.arg(8) as u32);
        self.open(out, access, attributes, iosb, f.arg(5) as u32, disposition, options)
    }

    /// NtOpenFile(*FileHandle, DesiredAccess, ObjectAttributes, *IoStatusBlock,
    /// ShareAccess, OpenOptions)
    pub fn open_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        self.open(f.arg(0), f.arg(1) as u32, f.arg(2), f.arg(3), 0, FILE_OPEN, f.arg(5) as u32)
    }

    /// `file_attributes` are for a file or directory this creates or overwrites.
    #[allow(clippy::too_many_arguments)]
    fn open(&mut self, out: u64, access: u32, attributes: u64, iosb: u64, file_attributes: u32, disposition: u32, options: u32) -> Result<(), NTSTATUS> {
        // Caching hints are accepted and ignored.
        let hints = FILE_WRITE_THROUGH | FILE_SEQUENTIAL_ONLY | FILE_RANDOM_ACCESS | FILE_NO_INTERMEDIATE_BUFFERING;
        let known = FILE_DIRECTORY_FILE | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_DELETE_ON_CLOSE | hints;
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
        let delete_on_close = options & FILE_DELETE_ON_CLOSE != 0;
        if delete_on_close && access & DELETE_ACCESS == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (read, write) = (access & READ_ACCESS != 0, access & WRITE_ACCESS != 0);
        let write_attributes = access & WRITE_ATTRIBUTES_ACCESS != 0;
        if let Some(console) = self.console_named(attributes)? {
            return self.give_handle(out, iosb, Object::Std(console), FILE_OPENED);
        }
        let target = self.resolve_attributes(attributes)?;
        // A read-only file cannot be deleted, so it cannot be opened to be deleted either.
        // Checked before anything is created or emptied.
        let new_read_only = file_attributes & FILE_ATTRIBUTE_READONLY != 0;
        let (object, information) = match target.info {
            Some(_) if disposition == FILE_CREATE => return Err(STATUS_OBJECT_NAME_COLLISION),
            Some(info) if info.directory => {
                if file_only {
                    return Err(STATUS_FILE_IS_A_DIRECTORY);
                }
                if delete_on_close {
                    return Err(self.not_implemented(format_args!("NtCreateFile of a directory with delete-on-close")));
                }
                if disposition != FILE_OPEN && disposition != FILE_OPEN_IF {
                    return Err(self.not_implemented(format_args!("overwriting a directory")));
                }
                (self.directory(target.host, write_attributes), FILE_OPENED)
            }
            Some(info) => {
                if dir_only {
                    return Err(STATUS_NOT_A_DIRECTORY);
                }
                let (truncate, information) = match disposition {
                    FILE_OPEN | FILE_OPEN_IF => (false, FILE_OPENED),
                    FILE_SUPERSEDE => (true, FILE_SUPERSEDED),
                    _ => (true, FILE_OVERWRITTEN),
                };
                if delete_on_close && (info.read_only || (truncate && new_read_only)) {
                    return Err(STATUS_CANNOT_DELETE);
                }
                // MAXIMUM_ALLOWED takes what a read-only file still gives.
                if info.read_only && (truncate || access & WRITE_ACCESS & !MAXIMUM_ALLOWED != 0) {
                    return Err(STATUS_ACCESS_DENIED);
                }
                let write = write && !info.read_only;
                let host = self.open_host(&target.host, write || truncate, false, truncate)?;
                (self.file(host, target.host, read, write, write_attributes, delete_on_close)?, information)
            }
            None if dir_only => {
                if disposition != FILE_CREATE && disposition != FILE_OPEN_IF {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                if delete_on_close {
                    return Err(self.not_implemented(format_args!("NtCreateFile of a directory with delete-on-close")));
                }
                self.platform.create_dir(&target.host).map_err(|e| host_status(self.platform, "create_dir", e))?;
                (self.directory(target.host, write_attributes), FILE_CREATED)
            }
            None => {
                if disposition == FILE_OPEN || disposition == FILE_OVERWRITE {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                }
                if delete_on_close && new_read_only {
                    return Err(STATUS_CANNOT_DELETE);
                }
                let host = self.open_host(&target.host, true, true, false)?;
                (self.file(host, target.host, read, write, write_attributes, delete_on_close)?, FILE_CREATED)
            }
        };
        if information != FILE_OPENED {
            // Nobody can miss these on a file that goes when it is closed.
            let ignored = if delete_on_close { FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_HIDDEN } else { 0 };
            self.new_attributes(&object, file_attributes & !ignored)?;
        }
        let delete = match &object {
            Object::File(file) if delete_on_close => Some((file.id, file.path.clone())),
            _ => None,
        };
        self.give_handle(out, iosb, object, information)?;
        // Only now, so that a call that fails deletes nothing.
        if let Some((id, path)) = delete {
            if !self.delete_on_close.iter().any(|d| d.id == id) {
                self.delete_on_close.push(DeleteOnClose { id, path, pending: false });
            }
        }
        Ok(())
    }

    /// Whether the file at `path` is only waiting for its last handle to close.
    fn delete_pending(&self, path: &str, id: FileId) -> bool {
        self.delete_on_close.iter().any(|d| d.pending && d.id == id && d.path == path)
    }

    /// A handle to `file` was closed: if it was the last one, delete a file that a
    /// handle with delete-on-close was opened to. The host file must still be open, so
    /// that the host cannot have given its number to another file.
    pub fn delete_closed(&mut self, file: &File) {
        let Some(index) = self.delete_on_close.iter().position(|d| d.id == file.id) else { return };
        self.delete_on_close[index].pending |= file.delete_on_close;
        let open = self.handles.objects().any(|o| matches!(o, Object::File(f) if f.id == file.id));
        if !open {
            let delete = self.delete_on_close.swap_remove(index);
            if delete.pending {
                self.delete_now(&delete);
            }
        }
    }

    /// The process ends, which closes every handle.
    pub fn delete_at_exit(&self) {
        for delete in &self.delete_on_close {
            self.delete_now(delete);
        }
    }

    fn delete_now(&self, delete: &DeleteOnClose) {
        // Its name may be gone, or another file's by now.
        let result = match self.platform.file_info(&delete.path) {
            Ok(info) if FileId::from(info) == delete.id => self.platform.remove_file(&delete.path),
            Ok(_) => Ok(()),
            Err(e) if matches!(e.kind, ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            // Closing succeeds all the same, so this is the only trace.
            self.platform.log(format_args!("delete on close: {e}"));
        }
    }

    /// Give a file or directory just created or overwritten the attributes asked for.
    /// The handle keeps its access to one made read-only. Attributes that are not kept
    /// are logged, and the call goes on: most are hints.
    fn new_attributes(&self, object: &Object, attributes: u32) -> Result<(), NTSTATUS> {
        let lost = attributes & !(FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY);
        if lost != 0 {
            self.not_implemented(format_args!("NtCreateFile attributes {lost:#x}"));
        }
        if attributes & FILE_ATTRIBUTE_READONLY == 0 {
            return Ok(());
        }
        let (target, host) = match object {
            Object::File(file) => (FileTarget::Open(file.host), Some(file.host)),
            Object::Directory(dir) => (FileTarget::Directory(&dir.path), None),
            _ => return Ok(()),
        };
        self.platform.set_read_only(target, true).map_err(|e| {
            // No handle holds the file yet, so nothing else would close it.
            if let Some(host) = host {
                self.platform.close_file(host);
            }
            host_status(self.platform, "set read-only", e)
        })
    }

    /// Finish an open: a handle to `object` in `out`, `information` in `iosb`.
    fn give_handle(&mut self, out: u64, iosb: u64, object: Object, information: u32) -> Result<(), NTSTATUS> {
        let handle = self.handles.insert(object);
        let wrote = guest::write(self.platform, out, handle);
        let status = match wrote {
            Ok(()) => crate::syscalls::complete(self.platform, iosb, STATUS_SUCCESS, information as usize),
            Err(e) => e,
        };
        if status != STATUS_SUCCESS {
            // The caller never learns the handle, so close it.
            self.close(handle);
            return Err(status);
        }
        Ok(())
    }

    fn file(&self, host: HostFile, path: String, read: bool, write: bool, write_attributes: bool, delete_on_close: bool) -> Result<Object, NTSTATUS> {
        let info = self.platform.handle_info(host).map_err(|e| {
            self.platform.close_file(host);
            host_status(self.platform, "file information", e)
        })?;
        Ok(Object::File(Arc::new(File { host, id: info.into(), delete_on_close, path, read, write, write_attributes, position: AtomicU64::new(0) })))
    }

    fn directory(&self, path: String, write_attributes: bool) -> Object {
        Object::Directory(Arc::new(Directory { path, write_attributes, scan: Lock::new(Scan::default()) }))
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
        if self.lock_conflict(file, start, length as u64, false) {
            return STATUS_FILE_LOCK_CONFLICT;
        }
        // Read through a bounce buffer, so a bad guest buffer fails the call instead
        // of faulting. The position moves only if every byte reached the guest.
        let mut chunk = alloc::vec![0u8; length.min(IO_CHUNK)];
        let mut done = 0;
        while done < length {
            let want = (length - done).min(IO_CHUNK);
            let n = match self.platform.read_at(file.host, start + done as u64, &mut chunk[..want]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return host_status(self.platform, "read", e),
            };
            if let Err(status) = guest::write_bytes(self.platform, buffer + done as u64, &chunk[..n]) {
                return status;
            }
            done += n;
        }
        file.position.store(start + done as u64, Ordering::Relaxed);
        let status = if done == 0 && length != 0 { STATUS_END_OF_FILE } else { STATUS_SUCCESS };
        crate::syscalls::complete(self.platform, iosb, status, done)
    }

    /// Write a guest buffer at the file's position, or at `offset`, moving the
    /// position past what was written.
    pub fn write_file_object(&self, file: &File, bytes: &[u8], offset: Option<u64>, iosb: u64) -> NTSTATUS {
        if !file.write {
            return STATUS_ACCESS_DENIED;
        }
        let start = offset.unwrap_or_else(|| file.position.load(Ordering::Relaxed));
        if self.lock_conflict(file, start, bytes.len() as u64, true) {
            return STATUS_FILE_LOCK_CONFLICT;
        }
        let mut done = 0;
        while done < bytes.len() {
            match self.platform.write_at(file.host, start + done as u64, &bytes[done..]) {
                Ok(n) => done += n,
                Err(e) => return host_status(self.platform, "write", e),
            }
        }
        file.position.store(start + done as u64, Ordering::Relaxed);
        crate::syscalls::complete(self.platform, iosb, STATUS_SUCCESS, done)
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
                let host = self.host_info(&object)?;
                let t: FileTimes = host.times;
                let basic = FILE_BASIC_INFORMATION {
                    CreationTime: filetime(t.created),
                    LastAccessTime: filetime(t.accessed),
                    LastWriteTime: filetime(t.modified),
                    ChangeTime: filetime(t.modified),
                    FileAttributes: file_attributes(&host),
                };
                put(self.platform, info, length, basic)?
            }
            FileStandardInformation => {
                let standard = FILE_STANDARD_INFORMATION {
                    AllocationSize: size as i64,
                    EndOfFile: size as i64,
                    NumberOfLinks: 1,
                    DeletePending: 0,
                    Directory: u8::from(directory),
                };
                put(self.platform, info, length, standard)?
            }
            FileInternalInformation => {
                let id = self.host_info(&object)?.id;
                put(self.platform, info, length, FILE_INTERNAL_INFORMATION { IndexNumber: id as i64 })?
            }
            FilePositionInformation => {
                let position = file.map_or(0, |f| f.position.load(Ordering::Relaxed));
                put(self.platform, info, length, FILE_POSITION_INFORMATION { CurrentByteOffset: position as i64 })?
            }
            _ => return Err(self.not_implemented(format_args!("NtQueryInformationFile class {class}"))),
        };
        status_result(crate::syscalls::complete(self.platform, iosb, STATUS_SUCCESS, written))
    }

    /// NtSetInformationFile(FileHandle, *IoStatusBlock, FileInformation, Length,
    /// FileInformationClass): times and attributes, position, end of file and rename.
    pub fn set_information_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, iosb, info, length, class) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3) as usize, f.arg(4) as i32);
        if info == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        match class {
            FileBasicInformation => {
                let basic = get::<FILE_BASIC_INFORMATION, _>(self.platform, info, length)?;
                self.set_basic(handle, &basic)?;
            }
            FilePositionInformation => {
                let file = self.file_object(handle)?;
                let position = get::<FILE_POSITION_INFORMATION, _>(self.platform, info, length)?.CurrentByteOffset;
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
                let end = get::<FILE_END_OF_FILE_INFORMATION, _>(self.platform, info, length)?.EndOfFile;
                let end = u64::try_from(end).map_err(|_| STATUS_INVALID_PARAMETER)?;
                self.platform.set_file_size(file.host, end).map_err(|e| host_status(self.platform, "set size", e))?;
            }
            FileRenameInformation => self.rename(handle, info, length)?,
            _ => return Err(self.not_implemented(format_args!("NtSetInformationFile class {class}"))),
        }
        status_result(crate::syscalls::complete(self.platform, iosb, STATUS_SUCCESS, 0))
    }

    /// Set the times and attributes that are not 0. What Bathyal cannot keep is
    /// refused before anything changes: a creation or change time, -1 and -2 (which
    /// stop and restart a handle's own updates), and hidden, system and other
    /// attributes. Clearing the archive attribute is ignored: every file reports it.
    fn set_basic(&self, handle: u64, basic: &FILE_BASIC_INFORMATION) -> Result<(), NTSTATUS> {
        let object = self.handles.get(handle).ok_or(STATUS_INVALID_HANDLE)?;
        let (target, may_write) = match &object {
            Object::File(file) => (FileTarget::Open(file.host), file.write_attributes),
            Object::Directory(dir) => (FileTarget::Directory(&dir.path), dir.write_attributes),
            _ => return Err(STATUS_OBJECT_TYPE_MISMATCH),
        };
        if !may_write {
            return Err(STATUS_ACCESS_DENIED);
        }
        if basic.CreationTime != 0 || basic.ChangeTime != 0 {
            return Err(self.not_implemented(format_args!("setting a file's creation or change time")));
        }
        let time = |ticks: i64| match ticks {
            0 => Ok(None),
            -1 | -2 => Err(self.not_implemented(format_args!("stopping a handle's file time updates"))),
            i64::MIN..0 => Err(STATUS_INVALID_PARAMETER),
            _ => match unix_ns(ticks) {
                Some(ns) => Ok(Some(ns)),
                None => Err(self.not_implemented(format_args!("file time {ticks:#x}"))),
            },
        };
        let (accessed, modified) = (time(basic.LastAccessTime)?, time(basic.LastWriteTime)?);
        let attributes = basic.FileAttributes;
        let mut kept = FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY;
        if let FileTarget::Directory(_) = target {
            kept |= FILE_ATTRIBUTE_DIRECTORY;
        }
        if attributes & !kept != 0 {
            return Err(self.not_implemented(format_args!("file attributes {attributes:#x}")));
        }
        if accessed.is_some() || modified.is_some() {
            self.platform.set_file_times(target, accessed, modified).map_err(|e| host_status(self.platform, "set times", e))?;
        }
        if attributes != 0 {
            let read_only = attributes & FILE_ATTRIBUTE_READONLY != 0;
            self.platform.set_read_only(target, read_only).map_err(|e| host_status(self.platform, "set read-only", e))?;
        }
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
        // The fixed fields, then the name that follows them. Read by copying: the
        // guest buffer need not be aligned.
        let r: FILE_RENAME_INFORMATION = guest::read(self.platform, info)?;
        let bytes = (r.FileNameLength as usize).min(length - name_offset);
        let name = guest::read_u16s(self.platform, info + name_offset as u64, bytes / 2)?;
        // SAFETY: both members of the union are a one-byte flag at offset 0.
        let (replace, root) = (unsafe { r.Anonymous.ReplaceIfExists } != 0, r.RootDirectory);
        if !root.is_null() {
            return Err(self.not_implemented(format_args!("rename relative to a directory handle")));
        }
        let to = self.resolve(&name)?;
        if to.info.is_some() && !replace {
            return Err(STATUS_OBJECT_NAME_COLLISION);
        }
        // A read-only file cannot be replaced, but its own name can change case.
        if to.host != from && to.info.is_some_and(|i| i.read_only) {
            return Err(STATUS_ACCESS_DENIED);
        }
        self.platform.rename(&from, &to.host, replace).map_err(|e| host_status(self.platform, "rename", e))?;
        // Files to delete keep their place, also inside a renamed directory.
        for delete in &mut self.delete_on_close {
            match delete.path.strip_prefix(&from) {
                Some(rest) if rest.is_empty() || rest.starts_with('/') => delete.path = alloc::format!("{}{rest}", to.host),
                _ => {}
            }
        }
        Ok(())
    }

    /// NtDeleteFile(ObjectAttributes): a file, or an empty directory.
    pub fn delete_file(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let target = self.resolve_attributes(f.arg(0))?;
        let info = target.info.ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        if info.read_only {
            return Err(STATUS_CANNOT_DELETE);
        }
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
            // "." and ".." report the listed directory's own times.
            let here = self.platform.file_info(&dir.path).map(|i| i.times).unwrap_or_default();
            let dot = FileInfo { directory: true, size: 0, times: here, ..FileInfo::default() };
            let mut list = alloc::vec![(String::from("."), dot), (String::from(".."), dot)];
            list.extend(entries.into_iter().map(|e| (e.name, e.info)));
            let wanted = if pattern == 0 {
                alloc::vec!['*']
            } else {
                let text = String::from_utf16_lossy(&unicode(self.platform, pattern)?);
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
            CreationTime: filetime(entry.times.created),
            LastAccessTime: filetime(entry.times.accessed),
            LastWriteTime: filetime(entry.times.modified),
            ChangeTime: filetime(entry.times.modified),
            EndOfFile: entry.size as i64,
            AllocationSize: entry.size as i64,
            FileAttributes: file_attributes(entry),
            FileNameLength: 2 * name.len() as u32,
            FileName: [0],
        };
        // SAFETY: the record's bytes, as far as its name.
        let mut bytes = unsafe { core::slice::from_raw_parts((&record as *const FILE_DIRECTORY_INFORMATION).cast::<u8>(), name_offset) }.to_vec();
        bytes.extend(name.iter().flat_map(|u| u.to_le_bytes()));
        guest::write_bytes(self.platform, info, &bytes)?;
        status_result(crate::syscalls::complete(self.platform, iosb, STATUS_SUCCESS, needed))?;
        scan.next = index + 1;
        scan.returned = true;
        Ok(())
    }
}

/// Guest buffers are copied through the host this many bytes at a time.
const IO_CHUNK: usize = 64 * 1024;

/// Write `value` into a guest buffer of `length` bytes; returns its size.
fn put<T: Copy, P: Platform>(platform: &P, buffer: u64, length: usize, value: T) -> Result<usize, NTSTATUS> {
    if buffer == 0 || length < size_of::<T>() {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    guest::write(platform, buffer, value)?;
    Ok(size_of::<T>())
}

/// Read a `T` from a guest buffer of `length` bytes.
fn get<T: Copy, P: Platform>(platform: &P, buffer: u64, length: usize) -> Result<T, NTSTATUS> {
    if length < size_of::<T>() {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    guest::read(platform, buffer)
}

/// `Ok` for STATUS_SUCCESS, else the status as an error.
fn status_result(status: NTSTATUS) -> Result<(), NTSTATUS> {
    if status == STATUS_SUCCESS { Ok(()) } else { Err(status) }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use platform::{FileInfo, Platform};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{FileBasicInformation, FileRenameInformation, FILE_BASIC_INFORMATION, FILE_RENAME_INFORMATION, FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE_IF};
    use windows_sys::Win32::Foundation::{
        STATUS_ACCESS_DENIED, STATUS_CANNOT_DELETE, STATUS_DELETE_PENDING, STATUS_INVALID_PARAMETER, STATUS_LOCK_NOT_GRANTED, STATUS_RANGE_NOT_LOCKED,
        NTSTATUS, STATUS_FILE_IS_A_DIRECTORY, STATUS_NOT_IMPLEMENTED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID,
        STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SUCCESS, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY};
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
        let delete = if options & FILE_DELETE_ON_CLOSE != 0 { 0x0001_0000 } else { 0 };
        let args = vec![&mut handle as *mut _ as u64, 0xc000_0000 | delete, &oa as *const _ as u64, &mut iosb as *mut _ as u64, 0, 0, 0, disposition as u64, options as u64];
        let status = crate::syscalls::tests_status(nt.create_file(&Call { args, ..Call::default() }));
        (status, iosb.Information)
    }

    #[test]
    fn names_resolve_without_regard_to_case() {
        let (nt, _) = nt();
        let file = FileInfo { directory: false, size: 4, ..FileInfo::default() };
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

    /// NtCreateFile for an existing file, returning its handle.
    fn open_existing(nt: &mut Nt<MockPlatform>, name: &str) -> u64 {
        let text = wide(name);
        let us = UNICODE_STRING { Length: 2 * text.len() as u16, MaximumLength: 2 * text.len() as u16, Buffer: text.as_ptr().cast_mut() };
        let oa = OBJECT_ATTRIBUTES { Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32, ObjectName: &us, ..unsafe { core::mem::zeroed() } };
        let mut handle = 0u64;
        let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
        let args = vec![&mut handle as *mut _ as u64, 0xc000_0000, &oa as *const _ as u64, &mut iosb as *mut _ as u64, 0, 0, 0, FILE_OPEN as u64, 0];
        assert_eq!(crate::syscalls::tests_status(nt.create_file(&Call { args, ..Call::default() })), STATUS_SUCCESS);
        handle
    }

    fn lock(nt: &mut Nt<MockPlatform>, handle: u64, offset: i64, length: i64, exclusive: bool) -> NTSTATUS {
        let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
        let args = vec![handle, 0, 0, 0, &mut iosb as *mut _ as u64, &offset as *const _ as u64, &length as *const _ as u64, 0, 1, u64::from(exclusive)];
        crate::syscalls::tests_status(nt.lock_file(&Call { args, ..Call::default() }))
    }

    fn unlock(nt: &mut Nt<MockPlatform>, handle: u64, offset: i64, length: i64) -> NTSTATUS {
        let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
        let args = vec![handle, &mut iosb as *mut _ as u64, &offset as *const _ as u64, &length as *const _ as u64, 0];
        crate::syscalls::tests_status(nt.unlock_file(&Call { args, ..Call::default() }))
    }

    #[test]
    fn byte_range_locks_follow_windows_rules() {
        let (mut nt, _) = nt();
        let (a, b) = (open_existing(&mut nt, "docs\\report.txt"), open_existing(&mut nt, "\\??\\C:\\Docs\\REPORT.txt"));
        assert_eq!(lock(&mut nt, a, 10, 10, false), STATUS_SUCCESS);
        assert_eq!(lock(&mut nt, b, 15, 10, false), STATUS_SUCCESS, "shared locks share");
        assert_eq!(lock(&mut nt, b, 0, 11, true), STATUS_LOCK_NOT_GRANTED, "exclusive over a shared lock");
        assert_eq!(lock(&mut nt, a, 0, 10, true), STATUS_SUCCESS, "adjacent ranges do not overlap");
        assert_eq!(lock(&mut nt, a, 5, 0, true), STATUS_SUCCESS, "zero length never conflicts");
        assert_eq!(lock(&mut nt, a, 0, 5, false), STATUS_SUCCESS, "shared over its own exclusive lock");
        assert_eq!(lock(&mut nt, b, 0, 5, false), STATUS_LOCK_NOT_GRANTED, "shared over another's exclusive lock");
        assert_eq!(unlock(&mut nt, b, 0, 5), STATUS_RANGE_NOT_LOCKED);
        assert_eq!(unlock(&mut nt, a, 0, 10), STATUS_SUCCESS);
        assert_eq!(unlock(&mut nt, a, 0, 10), STATUS_RANGE_NOT_LOCKED);
        // a still holds a shared lock on 0..5, so b cannot lock it exclusively until
        // a's handle closes, which releases a's locks.
        assert_eq!(lock(&mut nt, b, 0, 10, true), STATUS_LOCK_NOT_GRANTED);
        assert_eq!(nt.close(a), STATUS_SUCCESS);
        assert_eq!(lock(&mut nt, b, 0, 10, true), STATUS_SUCCESS);
    }

    fn set_basic(nt: &mut Nt<MockPlatform>, handle: u64, accessed: i64, written: i64, attributes: u32) -> NTSTATUS {
        let basic = FILE_BASIC_INFORMATION { CreationTime: 0, LastAccessTime: accessed, LastWriteTime: written, ChangeTime: 0, FileAttributes: attributes };
        let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
        let args = vec![handle, &mut iosb as *mut _ as u64, &basic as *const _ as u64, core::mem::size_of_val(&basic) as u64, FileBasicInformation as u64];
        crate::syscalls::tests_status(nt.set_information_file(&Call { args, ..Call::default() }))
    }

    fn delete(nt: &mut Nt<MockPlatform>, name: &str) -> NTSTATUS {
        let text = wide(name);
        let us = UNICODE_STRING { Length: 2 * text.len() as u16, MaximumLength: 2 * text.len() as u16, Buffer: text.as_ptr().cast_mut() };
        let oa = OBJECT_ATTRIBUTES { Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32, ObjectName: &us, ..unsafe { core::mem::zeroed() } };
        crate::syscalls::tests_status(nt.delete_file(&Call { args: vec![&oa as *const _ as u64], ..Call::default() }))
    }

    /// FileRenameInformation with ReplaceIfExists.
    fn rename_over(nt: &mut Nt<MockPlatform>, handle: u64, to: &str) -> NTSTATUS {
        let text = wide(to);
        let name_offset = core::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
        let mut buffer = vec![0u8; name_offset + 2 * text.len()];
        buffer[0] = 1;
        let length = core::mem::offset_of!(FILE_RENAME_INFORMATION, FileNameLength);
        buffer[length..length + 4].copy_from_slice(&(2 * text.len() as u32).to_le_bytes());
        for (bytes, unit) in buffer[name_offset..].as_chunks_mut::<2>().0.iter_mut().zip(&text) {
            *bytes = unit.to_le_bytes();
        }
        buffer.resize(buffer.len().max(core::mem::size_of::<FILE_RENAME_INFORMATION>()), 0);
        let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
        let args = vec![handle, &mut iosb as *mut _ as u64, buffer.as_ptr() as u64, buffer.len() as u64, FileRenameInformation as u64];
        crate::syscalls::tests_status(nt.set_information_file(&Call { args, ..Call::default() }))
    }

    #[test]
    fn delete_on_close_waits_for_the_last_handle() {
        let (mut nt, platform) = nt();
        let there = |path: &str| platform.contents(path).is_some();
        let doomed = |nt: &mut Nt<MockPlatform>, name: &str| {
            let (status, information) = create(nt, name, FILE_OPEN_IF, FILE_DELETE_ON_CLOSE);
            assert_eq!((status, information), (STATUS_SUCCESS, FILE_OPENED as usize));
        };
        // The first handle is 4, the next 8. Closed in either order.
        doomed(&mut nt, "docs\\report.txt");
        let other = open_existing(&mut nt, "docs\\report.txt");
        assert_eq!(nt.close(other), STATUS_SUCCESS);
        assert!(there("Docs/Report.TXT"), "the handle that asked is still open");
        let other = open_existing(&mut nt, "docs\\report.txt");
        assert_eq!(nt.close(4), STATUS_SUCCESS);
        assert!(there("Docs/Report.TXT"), "another handle is still open");
        for disposition in [FILE_OPEN, FILE_CREATE, FILE_OVERWRITE_IF] {
            assert_eq!(create(&mut nt, "docs\\report.txt", disposition, 0).0, STATUS_DELETE_PENDING);
        }
        assert_eq!(delete(&mut nt, "docs\\report.txt"), STATUS_DELETE_PENDING);
        assert_eq!(nt.close(other), STATUS_SUCCESS);
        assert!(!there("Docs/Report.TXT"));

        // It follows a rename, and leaves a file that took its old name.
        platform.add("Docs/a.tmp", Node::File(Vec::new()));
        doomed(&mut nt, "docs\\a.tmp");
        platform.add("other.txt", Node::File(b"other".to_vec()));
        let file = open_existing(&mut nt, "docs\\a.tmp");
        assert_eq!(rename_over(&mut nt, file, "docs\\b.tmp"), STATUS_SUCCESS);
        let other = open_existing(&mut nt, "other.txt");
        assert_eq!(rename_over(&mut nt, other, "docs\\a.tmp"), STATUS_SUCCESS);
        for handle in [4, file, other] {
            assert_eq!(nt.close(handle), STATUS_SUCCESS);
        }
        assert!(!there("Docs/b.tmp"));
        assert_eq!(platform.contents("Docs/a.tmp"), Some(Node::File(b"other".to_vec())));

        // Directories are not supported, and the process ending closes everything.
        assert_eq!(create(&mut nt, "docs", FILE_OPEN, FILE_DELETE_ON_CLOSE).0, STATUS_NOT_IMPLEMENTED);
        assert_eq!(create(&mut nt, "docs\\sub", FILE_CREATE, FILE_DELETE_ON_CLOSE | FILE_DIRECTORY_FILE).0, STATUS_NOT_IMPLEMENTED);
        assert!(!there("Docs/sub"));
        assert_eq!(create(&mut nt, "docs", FILE_OPEN, FILE_DELETE_ON_CLOSE | FILE_NON_DIRECTORY_FILE).0, STATUS_FILE_IS_A_DIRECTORY);
        assert_eq!(create(&mut nt, "docs", FILE_CREATE, FILE_DELETE_ON_CLOSE).0, STATUS_OBJECT_NAME_COLLISION);
        doomed(&mut nt, "docs\\a.tmp");
        nt.delete_at_exit();
        assert!(!there("Docs/a.tmp"));
    }

    #[test]
    fn read_only_files_refuse_writers() {
        let (mut nt, platform) = nt();
        let file = open_existing(&mut nt, "docs\\report.txt");
        assert_eq!(set_basic(&mut nt, file, 0, 0, FILE_ATTRIBUTE_READONLY), STATUS_SUCCESS);
        let info = platform.file_info("Docs/Report.TXT").unwrap();
        assert_eq!(super::file_attributes(&info), FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY);
        assert_eq!(create(&mut nt, "docs\\report.txt", FILE_OPEN, 0).0, STATUS_ACCESS_DENIED);
        assert_eq!(create(&mut nt, "docs\\report.txt", FILE_OVERWRITE_IF, 0).0, STATUS_ACCESS_DENIED);
        assert_eq!(platform.contents("Docs/Report.TXT"), Some(Node::File(b"data".to_vec())), "not emptied");
        // Times alone leave the attributes; hidden is refused and changes nothing.
        assert_eq!(set_basic(&mut nt, file, 0, crate::abi::UNIX_EPOCH_AS_FILETIME as i64 + 3, 0), STATUS_SUCCESS);
        assert_eq!(set_basic(&mut nt, file, 0, 1 << 60, FILE_ATTRIBUTE_HIDDEN), STATUS_NOT_IMPLEMENTED);
        let info = platform.file_info("Docs/Report.TXT").unwrap();
        assert_eq!((info.read_only, info.times.modified), (true, 300));
        assert_eq!(delete(&mut nt, "docs\\report.txt"), STATUS_CANNOT_DELETE);
        platform.add("other.txt", Node::File(Vec::new()));
        let other = open_existing(&mut nt, "other.txt");
        assert_eq!(rename_over(&mut nt, other, "docs\\report.txt"), STATUS_ACCESS_DENIED);
        assert_eq!(rename_over(&mut nt, file, "docs\\report.txt"), STATUS_SUCCESS, "its own name");
        assert!(platform.contents("Docs/Report.TXT").is_some() && platform.contents("other.txt").is_some());
        assert_eq!(set_basic(&mut nt, file, 0, i64::MIN, 0), STATUS_INVALID_PARAMETER);
        assert_eq!(set_basic(&mut nt, file, 0, i64::MAX, 0), STATUS_NOT_IMPLEMENTED, "past what the host can say");
        assert_eq!(set_basic(&mut nt, file, 0, 0, FILE_ATTRIBUTE_NORMAL), STATUS_SUCCESS);
        assert_eq!(create(&mut nt, "docs\\report.txt", FILE_OPEN, 0).0, STATUS_SUCCESS);
    }

    #[test]
    fn drive_c_is_the_working_directory() {
        let (nt, _) = nt();
        assert_eq!(resolve(&nt, "\\??\\C:\\docs\\report.txt").unwrap().host, "Docs/Report.TXT");
        assert_eq!(resolve(&nt, "\\??\\c:\\..\\..\\Docs").unwrap().host, "Docs", ".. stops at the root");
        assert_eq!(resolve(&nt, "\\??\\C:\\").unwrap().host, ".");
        assert_eq!(resolve(&nt, "\\??\\D:\\x"), Err(STATUS_OBJECT_PATH_NOT_FOUND));
        assert_eq!(resolve(&nt, "\\??\\nodrive"), Err(STATUS_OBJECT_NAME_INVALID));
    }
}
