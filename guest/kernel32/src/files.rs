// SPDX-License-Identifier: GPL-3.0-or-later
//! Files and directories, on top of ntdll's NT file calls.
//!
//! Original, from the Win32 documentation of each function and behavior observed on
//! Windows (tests/programs/files.c). Names pass to ntdll as given, relative to the
//! current directory; Windows would first make them full NT paths. Find handles are
//! directory handles. Share modes are not enforced.

use core::ffi::c_void;
use core::mem::{offset_of, size_of, zeroed};
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileBasicInformation, FileDirectoryInformation, FileEndOfFileInformation, FilePositionInformation, FileRenameInformation,
    FileStandardInformation, FILE_BASIC_INFORMATION, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DIRECTORY_INFORMATION, FILE_NON_DIRECTORY_FILE,
    FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_POSITION_INFORMATION, FILE_RENAME_INFORMATION,
    FILE_STANDARD_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Wdk::System::SystemServices::FILE_END_OF_FILE_INFORMATION;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILENAME_EXCED_RANGE, ERROR_FILE_EXISTS, ERROR_INVALID_PARAMETER, ERROR_NEGATIVE_SEEK,
    ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, FALSE, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, STATUS_END_OF_FILE,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, TRUE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CREATE_NEW, DELETE, FILE_BEGIN, FILE_CURRENT, FILE_END, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_FLAG_POSIX_SEMANTICS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, OPEN_ALWAYS, OPEN_EXISTING, SYNCHRONIZE, TRUNCATE_EXISTING, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};
use windows_sys::Win32::System::WindowsProgramming::{FILE_OPENED, FILE_OVERWRITTEN};

use crate::{not_implemented, set_last_error, succeeded};

#[link(name = "ntdll", kind = "raw-dylib")]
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
    fn NtClose(handle: HANDLE) -> NTSTATUS;
}

/// Share every way: Bathyal does not enforce share modes.
const SHARE_ALL: u32 = 7;
/// Longest name a UNICODE_STRING holds, in UTF-16 units.
const MAX_NAME: usize = 32767;

fn iosb() -> IO_STATUS_BLOCK {
    // SAFETY: all-zero is a valid IO_STATUS_BLOCK.
    unsafe { zeroed() }
}

/// A NUL-terminated name as a UNICODE_STRING, or None (error set) if too long.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
unsafe fn unicode(name: *const u16) -> Option<UNICODE_STRING> {
    let mut len = 0;
    // SAFETY: caller contract.
    while unsafe { *name.add(len) } != 0 {
        len += 1;
        if len > MAX_NAME {
            set_last_error(ERROR_FILENAME_EXCED_RANGE);
            return None;
        }
    }
    Some(UNICODE_STRING { Length: (2 * len) as u16, MaximumLength: (2 * len) as u16, Buffer: name.cast_mut() })
}

fn attributes(name: &UNICODE_STRING) -> OBJECT_ATTRIBUTES {
    // SAFETY: all-zero is a valid OBJECT_ATTRIBUTES; the fields that matter follow.
    let mut oa: OBJECT_ATTRIBUTES = unsafe { zeroed() };
    oa.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
    oa.ObjectName = name;
    oa
}

/// Open `name` with NtOpenFile.
///
/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
unsafe fn open(name: *const u16, access: u32, options: u32) -> Result<HANDLE, NTSTATUS> {
    // SAFETY: caller contract.
    let Some(us) = (unsafe { unicode(name) }) else { return Err(-1) };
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

/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateFileW(
    name: *const u16,
    access: u32,
    _share: u32,
    security: *const c_void,
    creation: u32,
    flags: u32,
    template: HANDLE,
) -> HANDLE {
    let unsupported = FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_POSIX_SEMANTICS;
    if !security.is_null() || !template.is_null() || flags & unsupported != 0 {
        not_implemented("kernel32.CreateFileW with security attributes, a template, or overlapped, delete-on-close, reparse or POSIX flags");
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
    // SAFETY: caller contract.
    let Some(us) = (unsafe { unicode(name) }) else { return INVALID_HANDLE_VALUE };
    let oa = attributes(&us);
    let (mut handle, mut io) = (ptr::null_mut(), iosb());
    // SAFETY: valid pointers for the call. Attribute bits pass through and are ignored.
    let status = unsafe { NtCreateFile(&mut handle, access | SYNCHRONIZE, &oa, &mut io, ptr::null(), flags & 0xffff, SHARE_ALL, disposition, options, ptr::null(), 0) };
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
    if !overlapped.is_null() {
        not_implemented("kernel32.ReadFile with OVERLAPPED");
        return FALSE;
    }
    let mut io = iosb();
    // SAFETY: arguments pass through to ntdll.
    let status = unsafe { NtReadFile(file, ptr::null_mut(), ptr::null(), ptr::null(), &mut io, buffer, length, ptr::null(), ptr::null()) };
    // A synchronous read at end of file succeeds with nothing read.
    if status == STATUS_END_OF_FILE {
        return TRUE;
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

/// # Safety
/// `name` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateDirectoryW(name: *const u16, security: *const c_void) -> BOOL {
    if !security.is_null() {
        not_implemented("kernel32.CreateDirectoryW with security attributes");
        return FALSE;
    }
    // SAFETY: caller contract.
    let Some(us) = (unsafe { unicode(name) }) else { return FALSE };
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
    let Some(us) = (unsafe { unicode(name) }) else { return FALSE };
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
    let Some(target) = (unsafe { unicode(to) }) else { return FALSE };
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
    // SAFETY: caller contract.
    let Some(whole) = (unsafe { unicode(pattern) }) else { return INVALID_HANDLE_VALUE };
    // SAFETY: the string is `whole.Length` bytes.
    let units = unsafe { core::slice::from_raw_parts(whole.Buffer, usize::from(whole.Length) / 2) };
    let split = units.iter().rposition(|&c| c == u16::from(b'\\') || c == u16::from(b'/'));
    // The directory part, NUL-terminated, and the name pattern after it.
    let mut dir = [0u16; 1024];
    let (dir_len, rest) = match split {
        Some(i) => (i, &units[i + 1..]),
        None => (1, units),
    };
    if dir_len >= dir.len() {
        set_last_error(ERROR_FILENAME_EXCED_RANGE);
        return INVALID_HANDLE_VALUE;
    }
    match split {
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
