// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Files and directories, on top of ntdll's NT file calls.
//!
//! Original, from the Win32 documentation of each function and behavior observed on
//! Windows (tests/programs/files.c, find_ex.c). Names pass to ntdll as given, relative to the
//! current directory; Windows would first make them full NT paths. Find handles are
//! directory handles. Share modes are not enforced.

use core::ffi::c_void;
use core::mem::{offset_of, size_of, zeroed};
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileBasicInformation, FileDirectoryInformation, FileEndOfFileInformation, FilePositionInformation, FileRenameInformation,
    FileStandardInformation, FILE_BASIC_INFORMATION, FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_DIRECTORY_INFORMATION, FILE_NON_DIRECTORY_FILE,
    FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_POSITION_INFORMATION, FILE_RENAME_INFORMATION,
    FILE_STANDARD_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Wdk::System::SystemServices::FILE_END_OF_FILE_INFORMATION;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILENAME_EXCED_RANGE, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NEGATIVE_SEEK,
    ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, FALSE, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, STATUS_END_OF_FILE,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, TRUE, UNICODE_STRING,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CREATE_NEW, DELETE, FILE_BEGIN, FILE_CURRENT, FILE_END, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_FLAG_POSIX_SEMANTICS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, OPEN_ALWAYS, OPEN_EXISTING, SYNCHRONIZE, TRUNCATE_EXISTING, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};
use windows_sys::Win32::System::WindowsProgramming::{FILE_OPENED, FILE_OVERWRITTEN};
use windows_sys::Wdk::Storage::FileSystem::{FileFsDeviceInformation, FileFsVolumeInformation, FileInternalInformation, FILE_INTERNAL_INFORMATION};
use windows_sys::Wdk::System::SystemServices::{FILE_FS_DEVICE_INFORMATION, FILE_FS_VOLUME_INFORMATION};
use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, FILETIME};
use windows_sys::Win32::Storage::FileSystem::{
    FindExInfoStandard, FindExSearchNameMatch, GetFileExInfoStandard, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_NORMAL, FILE_DEVICE_DISK, FILE_TYPE, FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE, FILE_TYPE_UNKNOWN,
    LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows_sys::Win32::System::Ioctl::{FILE_DEVICE_CONSOLE, FILE_DEVICE_NAMED_PIPE, FILE_DEVICE_NULL};

use crate::paths::{console_name, nt_name, units, Wide, MAX_NAME};
use crate::{not_implemented, set_last_error, succeeded};

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut HANDLE,
        access: u32,
        attributes: *const OBJECT_ATTRIBUTES,
        iosb: *mut IO_STATUS_BLOCK,
        allocation: *const i64,
        file_attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea: *const c_void,
        ea_length: u32,
    ) -> NTSTATUS;
    fn NtOpenFile(handle: *mut HANDLE, access: u32, attributes: *const OBJECT_ATTRIBUTES, iosb: *mut IO_STATUS_BLOCK, share: u32, options: u32) -> NTSTATUS;
    fn NtReadFile(
        handle: HANDLE,
        event: HANDLE,
        apc: *const c_void,
        apc_context: *const c_void,
        iosb: *mut IO_STATUS_BLOCK,
        buffer: *mut c_void,
        length: u32,
        offset: *const i64,
        key: *const u32,
    ) -> NTSTATUS;
    fn NtQueryInformationFile(handle: HANDLE, iosb: *mut IO_STATUS_BLOCK, info: *mut c_void, length: u32, class: i32) -> NTSTATUS;
    fn NtSetInformationFile(handle: HANDLE, iosb: *mut IO_STATUS_BLOCK, info: *const c_void, length: u32, class: i32) -> NTSTATUS;
    fn NtQueryDirectoryFile(
        handle: HANDLE,
        event: HANDLE,
        apc: *const c_void,
        apc_context: *const c_void,
        iosb: *mut IO_STATUS_BLOCK,
        info: *mut c_void,
        length: u32,
        class: i32,
        single: u8,
        pattern: *const UNICODE_STRING,
        restart: u8,
    ) -> NTSTATUS;
    fn NtDeleteFile(attributes: *const OBJECT_ATTRIBUTES) -> NTSTATUS;
    fn NtFlushBuffersFile(handle: HANDLE, iosb: *mut IO_STATUS_BLOCK) -> NTSTATUS;
    fn NtLockFile(
        handle: HANDLE,
        event: HANDLE,
        apc: *const c_void,
        apc_context: *const c_void,
        iosb: *mut IO_STATUS_BLOCK,
        offset: *const i64,
        length: *const i64,
        key: u32,
        fail_immediately: u8,
        exclusive: u8,
    ) -> NTSTATUS;
    fn NtUnlockFile(handle: HANDLE, iosb: *mut IO_STATUS_BLOCK, offset: *const i64, length: *const i64, key: u32) -> NTSTATUS;
    fn NtQueryVolumeInformationFile(handle: HANDLE, iosb: *mut IO_STATUS_BLOCK, info: *mut c_void, length: u32, class: i32) -> NTSTATUS;
    fn NtClose(handle: HANDLE) -> NTSTATUS;
}

/// Share every way: Bathyal does not enforce share modes.
const SHARE_ALL: u32 = 7;

fn iosb() -> IO_STATUS_BLOCK {
    // SAFETY: all-zero is a valid IO_STATUS_BLOCK.
    unsafe { zeroed() }
}

fn attributes(name: &UNICODE_STRING) -> OBJECT_ATTRIBUTES {
    // SAFETY: all-zero is a valid OBJECT_ATTRIBUTES; the fields that matter follow.
    let mut oa: OBJECT_ATTRIBUTES = unsafe { zeroed() };
    oa.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
    oa.ObjectName = name;
    oa
}

/// Whether the NT name `nt` leads to a directory; if not, the last error says why.
pub fn is_directory(nt: &Wide) -> bool {
    match open_nt(nt, FILE_TRAVERSE, FILE_DIRECTORY_FILE) {
        Ok(handle) => {
            close(handle);
            true
        }
        Err(status) => {
            failed(status);
            false
        }
    }
}

/// Open `name` with NtOpenFile.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
unsafe fn open(name: *const u16, access: u32, options: u32) -> Result<HANDLE, NTSTATUS> {
    // SAFETY: caller contract.
    let Some(nt) = (unsafe { nt_name(name) }) else { return Err(-1) };
    open_nt(&nt, access, options)
}

fn open_nt(nt: &Wide, access: u32, options: u32) -> Result<HANDLE, NTSTATUS> {
    let us = nt.unicode();
    let oa = attributes(&us);
    let (mut handle, mut io) = (ptr::null_mut(), iosb());
    // SAFETY: valid pointers for the call.
    let status = unsafe { NtOpenFile(&mut handle, access | SYNCHRONIZE, &oa, &mut io, SHARE_ALL, options | FILE_SYNCHRONOUS_IO_NONALERT) };
    if status < 0 { Err(status) } else { Ok(handle) }
}

/// Set the last error for a failed NTSTATUS (or leave it, for -1: already set).
fn failed(status: NTSTATUS) -> BOOL {
    if status != -1 {
        succeeded(status);
    }
    FALSE
}

fn close(handle: HANDLE) {
    // SAFETY: plain ntdll call.
    unsafe { NtClose(handle) };
}

/// Security attributes may only say whether a child process inherits the handle, which
/// changes nothing: Bathyal starts no child processes.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string; `security` null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateFileW(
    name: *const u16,
    access: u32,
    _share: u32,
    security: *const SECURITY_ATTRIBUTES,
    creation: u32,
    flags: u32,
    template: HANDLE,
) -> HANDLE {
    let unsupported = FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_POSIX_SEMANTICS;
    // SAFETY: caller contract.
    let descriptor = unsafe { security.as_ref() }.is_some_and(|s| !s.lpSecurityDescriptor.is_null());
    if descriptor || !template.is_null() || flags & unsupported != 0 {
        not_implemented("kernel32.CreateFileW with a security descriptor, a template, or overlapped, reparse or POSIX flags");
        return INVALID_HANDLE_VALUE;
    }
    let disposition = match creation {
        CREATE_NEW => FILE_CREATE,
        CREATE_ALWAYS => FILE_OVERWRITE_IF,
        OPEN_EXISTING => FILE_OPEN,
        OPEN_ALWAYS => FILE_OPEN_IF,
        TRUNCATE_EXISTING => FILE_OVERWRITE,
        _ => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE_VALUE;
        }
    };
    // Directories open only with backup semantics.
    let mut options = FILE_SYNCHRONOUS_IO_NONALERT;
    if flags & FILE_FLAG_BACKUP_SEMANTICS == 0 {
        options |= FILE_NON_DIRECTORY_FILE;
    }
    let mut access = access | SYNCHRONIZE;
    if flags & FILE_FLAG_DELETE_ON_CLOSE != 0 {
        options |= FILE_DELETE_ON_CLOSE;
        access |= DELETE;
    }
    // SAFETY: caller contract.
    let Some(nt) = (unsafe { console_name(name).or_else(|| nt_name(name)) }) else { return INVALID_HANDLE_VALUE };
    let us = nt.unicode();
    let oa = attributes(&us);
    let (mut handle, mut io) = (ptr::null_mut(), iosb());
    // SAFETY: valid pointers for the call. The low 16 bits are the attributes.
    let status = unsafe { NtCreateFile(&mut handle, access, &oa, &mut io, ptr::null(), flags & 0xffff, SHARE_ALL, disposition, options, ptr::null(), 0) };
    if status < 0 {
        // Observed on Windows: an existing file fails CREATE_NEW with ERROR_FILE_EXISTS,
        // where other calls report ERROR_ALREADY_EXISTS.
        if status == STATUS_OBJECT_NAME_COLLISION && creation == CREATE_NEW {
            set_last_error(ERROR_FILE_EXISTS);
        } else {
            succeeded(status);
        }
        return INVALID_HANDLE_VALUE;
    }
    // Observed on Windows: success sets the last error, to ERROR_ALREADY_EXISTS when
    // OPEN_ALWAYS or CREATE_ALWAYS found the file.
    let existed = (creation == OPEN_ALWAYS && io.Information == FILE_OPENED as usize) || (creation == CREATE_ALWAYS && io.Information == FILE_OVERWRITTEN as usize);
    set_last_error(if existed { ERROR_ALREADY_EXISTS } else { ERROR_SUCCESS });
    handle
}

/// # Safety
/// `buffer` must be writable for `length` bytes; `read` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn ReadFile(file: HANDLE, buffer: *mut c_void, length: u32, read: *mut u32, overlapped: *mut OVERLAPPED) -> BOOL {
    if !read.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *read = 0 };
    }
    // An OVERLAPPED on a synchronous handle gives the byte offset; handles opened for
    // overlapped I/O do not exist in Bathyal (CreateFileW refuses the flag).
    let offset = if overlapped.is_null() {
        None
    } else {
        // SAFETY: caller-provided OVERLAPPED.
        if !unsafe { (*overlapped).hEvent }.is_null() {
            not_implemented("kernel32.ReadFile with an OVERLAPPED event");
            return FALSE;
        }
        // SAFETY: caller-provided OVERLAPPED.
        Some(unsafe { overlapped_offset(overlapped) })
    };
    let mut io = iosb();
    let offset_ptr = offset.as_ref().map_or(ptr::null(), |o| o as *const i64);
    // SAFETY: arguments pass through to ntdll.
    let status = unsafe { NtReadFile(file, ptr::null_mut(), ptr::null(), ptr::null(), &mut io, buffer, length, offset_ptr, ptr::null()) };
    if !overlapped.is_null() {
        // SAFETY: caller-provided OVERLAPPED; Windows records the result there.
        unsafe {
            (*overlapped).Internal = status as usize;
            (*overlapped).InternalHigh = io.Information;
        }
    }
    if status == STATUS_END_OF_FILE {
        // Documented: at end of file a synchronous read succeeds with nothing read,
        // but one given an OVERLAPPED fails with ERROR_HANDLE_EOF.
        if overlapped.is_null() {
            return TRUE;
        }
        set_last_error(ERROR_HANDLE_EOF);
        return FALSE;
    }
    if !succeeded(status) {
        return FALSE;
    }
    if !read.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *read = io.Information as u32 };
    }
    TRUE
}

fn query<T>(file: HANDLE, class: i32) -> Result<T, BOOL> {
    // SAFETY: T is a plain information struct; all-zero is valid.
    let mut info: T = unsafe { zeroed() };
    let mut io = iosb();
    // SAFETY: info is writable for its size.
    let status = unsafe { NtQueryInformationFile(file, &mut io, (&mut info as *mut T).cast(), size_of::<T>() as u32, class) };
    if succeeded(status) { Ok(info) } else { Err(FALSE) }
}

fn set<T>(file: HANDLE, class: i32, info: &T) -> BOOL {
    let mut io = iosb();
    // SAFETY: info is readable for its size.
    let status = unsafe { NtSetInformationFile(file, &mut io, (info as *const T).cast(), size_of::<T>() as u32, class) };
    if succeeded(status) { TRUE } else { FALSE }
}

/// # Safety
/// `size` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileSizeEx(file: HANDLE, size: *mut i64) -> BOOL {
    match query::<FILE_STANDARD_INFORMATION>(file, FileStandardInformation) {
        Ok(info) => {
            // SAFETY: caller-provided out pointer.
            unsafe { *size = info.EndOfFile };
            TRUE
        }
        Err(e) => e,
    }
}

/// # Safety
/// `new_position` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SetFilePointerEx(file: HANDLE, distance: i64, new_position: *mut i64, method: u32) -> BOOL {
    let base = match method {
        FILE_BEGIN => 0,
        FILE_CURRENT => match query::<FILE_POSITION_INFORMATION>(file, FilePositionInformation) {
            Ok(info) => info.CurrentByteOffset,
            Err(e) => return e,
        },
        FILE_END => match query::<FILE_STANDARD_INFORMATION>(file, FileStandardInformation) {
            Ok(info) => info.EndOfFile,
            Err(e) => return e,
        },
        _ => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    };
    let Some(position) = base.checked_add(distance).filter(|p| *p >= 0) else {
        set_last_error(ERROR_NEGATIVE_SEEK);
        return FALSE;
    };
    if set(file, FilePositionInformation, &FILE_POSITION_INFORMATION { CurrentByteOffset: position }) == FALSE {
        return FALSE;
    }
    if !new_position.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *new_position = position };
    }
    TRUE
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn SetEndOfFile(file: HANDLE) -> BOOL {
    match query::<FILE_POSITION_INFORMATION>(file, FilePositionInformation) {
        Ok(info) => set(file, FileEndOfFileInformation, &FILE_END_OF_FILE_INFORMATION { EndOfFile: info.CurrentByteOffset }),
        Err(e) => e,
    }
}

/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileAttributesW(name: *const u16) -> u32 {
    // SAFETY: caller contract.
    let handle = match unsafe { open(name, FILE_READ_ATTRIBUTES, 0) } {
        Ok(h) => h,
        Err(status) => {
            failed(status);
            return INVALID_FILE_ATTRIBUTES;
        }
    };
    let info = query::<FILE_BASIC_INFORMATION>(handle, FileBasicInformation);
    close(handle);
    info.map_or(INVALID_FILE_ATTRIBUTES, |i| i.FileAttributes)
}

/// Set or clear the read-only attribute, the one Bathyal keeps; see nt/src/files.rs.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SetFileAttributesW(name: *const u16, attributes: u32) -> BOOL {
    // SAFETY: caller contract.
    let handle = match unsafe { open(name, FILE_WRITE_ATTRIBUTES, 0) } {
        Ok(h) => h,
        Err(status) => return failed(status),
    };
    // Zero tells NT to leave the attributes alone; here it means none.
    let attributes = if attributes == 0 { FILE_ATTRIBUTE_NORMAL } else { attributes };
    let ok = set(handle, FileBasicInformation, &FILE_BASIC_INFORMATION { CreationTime: 0, LastAccessTime: 0, LastWriteTime: 0, ChangeTime: 0, FileAttributes: attributes });
    close(handle);
    ok
}

/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateDirectoryW(name: *const u16, security: *const c_void) -> BOOL {
    if !security.is_null() {
        not_implemented("kernel32.CreateDirectoryW with security attributes");
        return FALSE;
    }
    // SAFETY: caller contract.
    let Some(nt) = (unsafe { nt_name(name) }) else { return FALSE };
    let us = nt.unicode();
    let oa = attributes(&us);
    let (mut handle, mut io) = (ptr::null_mut(), iosb());
    // SAFETY: valid pointers for the call.
    let status = unsafe {
        NtCreateFile(&mut handle, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &mut io, ptr::null(), 0, SHARE_ALL, FILE_CREATE, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, ptr::null(), 0)
    };
    if !succeeded(status) {
        return FALSE;
    }
    close(handle);
    TRUE
}

/// Delete a file (`directory` false) or an empty directory. Opening it first gives
/// the type errors Windows reports: a directory for DeleteFileW, a file for
/// RemoveDirectoryW.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
unsafe fn delete(name: *const u16, directory: bool) -> BOOL {
    let options = if directory { FILE_DIRECTORY_FILE } else { FILE_NON_DIRECTORY_FILE };
    // SAFETY: caller contract.
    match unsafe { open(name, DELETE, options) } {
        Ok(h) => close(h),
        Err(status) => return failed(status),
    }
    // SAFETY: caller contract.
    let Some(nt) = (unsafe { nt_name(name) }) else { return FALSE };
    let us = nt.unicode();
    // SAFETY: valid object attributes.
    if succeeded(unsafe { NtDeleteFile(&attributes(&us)) }) { TRUE } else { FALSE }
}

/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DeleteFileW(name: *const u16) -> BOOL {
    // SAFETY: caller contract.
    unsafe { delete(name, false) }
}

/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RemoveDirectoryW(name: *const u16) -> BOOL {
    // SAFETY: caller contract.
    unsafe { delete(name, true) }
}

/// # Safety
/// Both names must be NUL-terminated UTF-16 strings.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn MoveFileW(from: *const u16, to: *const u16) -> BOOL {
    // SAFETY: caller contract.
    unsafe { MoveFileExW(from, to, 0) }
}

/// Renames only: no copying between volumes, no delayed moves.
///
/// # Safety
/// Both names must be NUL-terminated UTF-16 strings.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> BOOL {
    if flags & !MOVEFILE_REPLACE_EXISTING != 0 {
        not_implemented("kernel32.MoveFileExW flags other than MOVEFILE_REPLACE_EXISTING");
        return FALSE;
    }
    // SAFETY: caller contract.
    let Some(target) = (unsafe { nt_name(to) }) else { return FALSE };
    let target = target.unicode();
    let name_offset = offset_of!(FILE_RENAME_INFORMATION, FileName);
    // Room for the header and the longest name, 8-byte aligned.
    let mut buffer = [0u64; (64 + 2 * MAX_NAME) / 8];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: the buffer holds the header and the name.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = u8::from(flags & MOVEFILE_REPLACE_EXISTING != 0);
        (*info).FileNameLength = u32::from(target.Length);
        ptr::copy_nonoverlapping(target.Buffer, (info as usize + name_offset) as *mut u16, usize::from(target.Length) / 2);
    }
    // SAFETY: caller contract.
    let handle = match unsafe { open(from, DELETE, 0) } {
        Ok(h) => h,
        Err(status) => return failed(status),
    };
    let mut io = iosb();
    let length = (name_offset + usize::from(target.Length)) as u32;
    // SAFETY: info is readable for `length` bytes.
    let status = unsafe { NtSetInformationFile(handle, &mut io, info.cast(), length, FileRenameInformation) };
    close(handle);
    if succeeded(status) { TRUE } else { FALSE }
}

/// An NT time as a FILETIME.
fn filetime(t: i64) -> FILETIME {
    FILETIME { dwLowDateTime: t as u32, dwHighDateTime: (t >> 32) as u32 }
}

/// Fill `data` from the next directory entry; Err carries the failure status.
fn next_entry(dir: HANDLE, pattern: *const UNICODE_STRING, data: *mut WIN32_FIND_DATAW) -> Result<(), NTSTATUS> {
    let name_offset = offset_of!(FILE_DIRECTORY_INFORMATION, FileName);
    let mut buffer = [0u64; (64 + 2 * 260) / 8];
    let mut io = iosb();
    // SAFETY: the buffer is writable for its size.
    let status = unsafe {
        NtQueryDirectoryFile(dir, ptr::null_mut(), ptr::null(), ptr::null(), &mut io, buffer.as_mut_ptr().cast(), size_of_val(&buffer) as u32, FileDirectoryInformation, 1, pattern, 0)
    };
    if status < 0 {
        return Err(status);
    }
    // SAFETY: ntdll filled one FILE_DIRECTORY_INFORMATION; data is caller-provided.
    unsafe {
        let entry = &*buffer.as_ptr().cast::<FILE_DIRECTORY_INFORMATION>();
        let name = core::slice::from_raw_parts((buffer.as_ptr() as usize + name_offset) as *const u16, entry.FileNameLength as usize / 2);
        ptr::write_bytes(data, 0, 1);
        let d = &mut *data;
        d.dwFileAttributes = entry.FileAttributes;
        d.ftCreationTime = filetime(entry.CreationTime);
        d.ftLastAccessTime = filetime(entry.LastAccessTime);
        d.ftLastWriteTime = filetime(entry.LastWriteTime);
        d.nFileSizeHigh = (entry.EndOfFile as u64 >> 32) as u32;
        d.nFileSizeLow = entry.EndOfFile as u32;
        let n = name.len().min(d.cFileName.len() - 1);
        d.cFileName[..n].copy_from_slice(&name[..n]);
    }
    Ok(())
}

/// # Safety
/// `pattern` must be a NUL-terminated UTF-16 string; `data` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FindFirstFileW(pattern: *const u16, data: *mut WIN32_FIND_DATAW) -> HANDLE {
    const COLON: u16 = b':' as u16;
    // SAFETY: caller contract.
    let Some(units) = (unsafe { units(pattern) }) else { return INVALID_HANDLE_VALUE };
    // Observed on Windows: a name with nothing to search for fails before anything is
    // opened, so a missing directory is not reported as one.
    let separator = |c: u16| c == u16::from(b'\\') || c == u16::from(b'/');
    let refused = match *units {
        [] => Some(ERROR_PATH_NOT_FOUND),
        // The root of a drive, named or not.
        [c] | [_, COLON, c] if separator(c) => Some(ERROR_FILE_NOT_FOUND),
        [.., c] if separator(c) => Some(ERROR_INVALID_PARAMETER),
        _ => None,
    };
    if let Some(error) = refused {
        set_last_error(error);
        return INVALID_HANDLE_VALUE;
    }
    let split = units.iter().rposition(|&c| separator(c));
    // The directory part, NUL-terminated, and the name pattern after it.
    let mut dir = [0u16; 1024];
    let (dir_len, rest) = match split {
        // A pattern in the root: the directory is the separator itself.
        Some(0) => (1, &units[1..]),
        Some(i) => (i, &units[i + 1..]),
        None => (1, units),
    };
    if dir_len >= dir.len() {
        set_last_error(ERROR_FILENAME_EXCED_RANGE);
        return INVALID_HANDLE_VALUE;
    }
    match split {
        Some(0) => dir[0] = units[0],
        Some(i) => dir[..i].copy_from_slice(&units[..i]),
        None => dir[0] = u16::from(b'.'),
    }
    // SAFETY: dir is NUL-terminated.
    let handle = match unsafe { open(dir.as_ptr(), FILE_LIST_DIRECTORY, FILE_DIRECTORY_FILE) } {
        Ok(h) => h,
        // Observed on Windows: a missing directory reports ERROR_PATH_NOT_FOUND.
        Err(STATUS_OBJECT_NAME_NOT_FOUND) => {
            set_last_error(ERROR_PATH_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
        Err(status) => {
            failed(status);
            return INVALID_HANDLE_VALUE;
        }
    };
    let name = UNICODE_STRING { Length: (2 * rest.len()) as u16, MaximumLength: (2 * rest.len()) as u16, Buffer: rest.as_ptr().cast_mut() };
    match next_entry(handle, &name, data) {
        Ok(()) => handle,
        Err(status) => {
            close(handle);
            succeeded(status);
            INVALID_HANDLE_VALUE
        }
    }
}

/// Lists as FindFirstFileW does; any other level, search, filter or flag is a stub.
///
/// # Safety
/// `pattern` must be a NUL-terminated UTF-16 string; `data` must be writable for a
/// WIN32_FIND_DATAW.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FindFirstFileExW(pattern: *const u16, level: i32, data: *mut c_void, search: i32, filter: *const c_void, flags: u32) -> HANDLE {
    if level != FindExInfoStandard || search != FindExSearchNameMatch || !filter.is_null() || flags != 0 {
        not_implemented("kernel32.FindFirstFileExW other than a standard search by name");
        return INVALID_HANDLE_VALUE;
    }
    // SAFETY: caller contract.
    unsafe { FindFirstFileW(pattern, data.cast()) }
}

/// # Safety
/// `data` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FindNextFileW(find: HANDLE, data: *mut WIN32_FIND_DATAW) -> BOOL {
    match next_entry(find, ptr::null(), data) {
        Ok(()) => TRUE,
        Err(status) => failed(status),
    }
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn FindClose(find: HANDLE) -> BOOL {
    // SAFETY: plain ntdll call.
    if succeeded(unsafe { NtClose(find) }) { TRUE } else { FALSE }
}

/// # Safety
/// `name` must be a NUL-terminated UTF-16 string; `info` writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileAttributesExW(name: *const u16, level: i32, info: *mut c_void) -> BOOL {
    if level != GetFileExInfoStandard {
        not_implemented("kernel32.GetFileAttributesExW level");
        return FALSE;
    }
    // SAFETY: caller contract.
    let handle = match unsafe { open(name, FILE_READ_ATTRIBUTES, 0) } {
        Ok(h) => h,
        Err(status) => return failed(status),
    };
    let basic = query::<FILE_BASIC_INFORMATION>(handle, FileBasicInformation);
    let standard = query::<FILE_STANDARD_INFORMATION>(handle, FileStandardInformation);
    close(handle);
    let (Ok(basic), Ok(standard)) = (basic, standard) else { return FALSE };
    // SAFETY: caller contract.
    unsafe {
        *info.cast::<WIN32_FILE_ATTRIBUTE_DATA>() = WIN32_FILE_ATTRIBUTE_DATA {
            dwFileAttributes: basic.FileAttributes,
            ftCreationTime: filetime(basic.CreationTime),
            ftLastAccessTime: filetime(basic.LastAccessTime),
            ftLastWriteTime: filetime(basic.LastWriteTime),
            nFileSizeHigh: (standard.EndOfFile as u64 >> 32) as u32,
            nFileSizeLow: standard.EndOfFile as u32,
        };
    }
    TRUE
}

/// The attributes, times, size and identity of an open file or directory. A pipe
/// has none of them but FILE_ATTRIBUTE_NORMAL, as on Windows.
///
/// # Safety
/// `info` must be writable.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileInformationByHandle(file: HANDLE, info: *mut BY_HANDLE_FILE_INFORMATION) -> BOOL {
    if GetFileType(file) == FILE_TYPE_PIPE {
        // SAFETY: caller contract.
        unsafe { *info = BY_HANDLE_FILE_INFORMATION { dwFileAttributes: FILE_ATTRIBUTE_NORMAL, nNumberOfLinks: 1, ..zeroed() } };
        return TRUE;
    }
    // One after the other: the last error is the first failure's.
    let Ok(basic) = query::<FILE_BASIC_INFORMATION>(file, FileBasicInformation) else { return FALSE };
    let Ok(standard) = query::<FILE_STANDARD_INFORMATION>(file, FileStandardInformation) else { return FALSE };
    let Ok(internal) = query::<FILE_INTERNAL_INFORMATION>(file, FileInternalInformation) else { return FALSE };
    // SAFETY: all-zero is valid.
    let mut volume: FILE_FS_VOLUME_INFORMATION = unsafe { zeroed() };
    let mut io = iosb();
    // SAFETY: valid buffer of the size given.
    let status = unsafe { NtQueryVolumeInformationFile(file, &mut io, (&raw mut volume).cast(), size_of::<FILE_FS_VOLUME_INFORMATION>() as u32, FileFsVolumeInformation) };
    if !succeeded(status) {
        return FALSE;
    }
    // SAFETY: caller contract.
    unsafe {
        *info = BY_HANDLE_FILE_INFORMATION {
            dwFileAttributes: basic.FileAttributes,
            ftCreationTime: filetime(basic.CreationTime),
            ftLastAccessTime: filetime(basic.LastAccessTime),
            ftLastWriteTime: filetime(basic.LastWriteTime),
            dwVolumeSerialNumber: volume.VolumeSerialNumber,
            nFileSizeHigh: (standard.EndOfFile as u64 >> 32) as u32,
            nFileSizeLow: standard.EndOfFile as u32,
            nNumberOfLinks: standard.NumberOfLinks,
            nFileIndexHigh: (internal.IndexNumber as u64 >> 32) as u32,
            nFileIndexLow: internal.IndexNumber as u32,
        };
    }
    TRUE
}

/// ANSI names are ASCII until code pages exist (see text.rs).
///
/// # Safety
/// `name` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetFileAttributesA(name: *const u8) -> u32 {
    let mut wide = [0u16; 261];
    let mut i = 0;
    loop {
        // SAFETY: caller contract.
        let b = unsafe { *name.add(i) };
        if b >= 0x80 {
            not_implemented("kernel32.GetFileAttributesA: a name beyond ASCII");
            return INVALID_FILE_ATTRIBUTES;
        }
        if i == wide.len() - 1 && b != 0 {
            set_last_error(ERROR_FILENAME_EXCED_RANGE);
            return INVALID_FILE_ATTRIBUTES;
        }
        wide[i] = u16::from(b);
        if b == 0 {
            break;
        }
        i += 1;
    }
    // SAFETY: `wide` is NUL-terminated.
    unsafe { GetFileAttributesW(wide.as_ptr()) }
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn FlushFileBuffers(file: HANDLE) -> BOOL {
    let mut io = iosb();
    // SAFETY: plain ntdll call.
    if succeeded(unsafe { NtFlushBuffersFile(file, &mut io) }) { TRUE } else { FALSE }
}

/// The byte offset an OVERLAPPED carries.
///
/// # Safety
/// `overlapped` must point to an OVERLAPPED.
unsafe fn overlapped_offset(overlapped: *const OVERLAPPED) -> i64 {
    // SAFETY: caller contract.
    unsafe {
        let o = &(*overlapped).Anonymous.Anonymous;
        (i64::from(o.OffsetHigh) << 32) | i64::from(o.Offset)
    }
}

/// Locks are taken at once or not at all: waiting for one (no
/// LOCKFILE_FAIL_IMMEDIATELY) is not implemented.
///
/// # Safety
/// `overlapped` must point to an OVERLAPPED.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LockFileEx(file: HANDLE, flags: u32, _reserved: u32, low: u32, high: u32, overlapped: *mut OVERLAPPED) -> BOOL {
    if overlapped.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    // SAFETY: caller contract.
    let offset = unsafe { overlapped_offset(overlapped) };
    let length = (i64::from(high) << 32) | i64::from(low);
    let mut io = iosb();
    let (fail_now, exclusive) = (u8::from(flags & LOCKFILE_FAIL_IMMEDIATELY != 0), u8::from(flags & LOCKFILE_EXCLUSIVE_LOCK != 0));
    // SAFETY: valid pointers for the call.
    let status = unsafe { NtLockFile(file, ptr::null_mut(), ptr::null(), ptr::null(), &mut io, &offset, &length, 0, fail_now, exclusive) };
    if succeeded(status) { TRUE } else { FALSE }
}

/// # Safety
/// `overlapped` must point to an OVERLAPPED.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn UnlockFileEx(file: HANDLE, _reserved: u32, low: u32, high: u32, overlapped: *mut OVERLAPPED) -> BOOL {
    if overlapped.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    // SAFETY: caller contract.
    let offset = unsafe { overlapped_offset(overlapped) };
    let length = (i64::from(high) << 32) | i64::from(low);
    let mut io = iosb();
    // SAFETY: valid pointers for the call.
    if succeeded(unsafe { NtUnlockFile(file, &mut io, &offset, &length, 0) }) { TRUE } else { FALSE }
}

/// What kind of object a handle is on: a file, a character device (console or
/// NUL) or a pipe.
// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn GetFileType(file: HANDLE) -> FILE_TYPE {
    let mut info = FILE_FS_DEVICE_INFORMATION { DeviceType: 0, Characteristics: 0 };
    let mut io = iosb();
    // SAFETY: valid buffer of the size given.
    let status = unsafe { NtQueryVolumeInformationFile(file, &mut io, (&mut info as *mut FILE_FS_DEVICE_INFORMATION).cast(), size_of::<FILE_FS_DEVICE_INFORMATION>() as u32, FileFsDeviceInformation) };
    if !succeeded(status) {
        return FILE_TYPE_UNKNOWN;
    }
    set_last_error(ERROR_SUCCESS);
    match info.DeviceType {
        FILE_DEVICE_CONSOLE | FILE_DEVICE_NULL => FILE_TYPE_CHAR,
        FILE_DEVICE_NAMED_PIPE => FILE_TYPE_PIPE,
        FILE_DEVICE_DISK => FILE_TYPE_DISK,
        _ => FILE_TYPE_UNKNOWN,
    }
}

/// Set the times given; a null or zero one stays as it is.
///
/// # Safety
/// Each time must be null or readable.
// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SetFileTime(file: HANDLE, created: *const FILETIME, accessed: *const FILETIME, written: *const FILETIME) -> BOOL {
    let ticks = |t: *const FILETIME| {
        // SAFETY: caller contract.
        unsafe { t.as_ref() }.map_or(0, |t| (i64::from(t.dwHighDateTime) << 32) | i64::from(t.dwLowDateTime))
    };
    set(file, FileBasicInformation, &FILE_BASIC_INFORMATION { CreationTime: ticks(created), LastAccessTime: ticks(accessed), LastWriteTime: ticks(written), ChangeTime: 0, FileAttributes: 0 })
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn GetOverlappedResult(_file: HANDLE, _overlapped: *const OVERLAPPED, _transferred: *mut u32, _wait: BOOL) -> BOOL {
    not_implemented("kernel32.GetOverlappedResult");
    FALSE
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn CreateFileMappingW(_file: HANDLE, _security: *const c_void, _protect: u32, _high: u32, _low: u32, _name: *const u16) -> HANDLE {
    not_implemented("kernel32.CreateFileMappingW");
    ptr::null_mut()
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn MapViewOfFile(_mapping: HANDLE, _access: u32, _high: u32, _low: u32, _bytes: usize) -> *mut c_void {
    not_implemented("kernel32.MapViewOfFile");
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "system" fn UnmapViewOfFile(_base: *const c_void) -> BOOL {
    not_implemented("kernel32.UnmapViewOfFile");
    FALSE
}

#[unsafe(no_mangle)]
pub extern "system" fn FlushViewOfFile(_base: *const c_void, _bytes: usize) -> BOOL {
    not_implemented("kernel32.FlushViewOfFile");
    FALSE
}
