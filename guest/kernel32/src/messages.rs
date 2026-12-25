// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! FormatMessageW: a text for an error number.
//!
//! Original. The texts are Bathyal's own wording, written from what each error means
//! here, and never Windows' wording (Rihoj, 2026-12-25, #144): a program that prints
//! one shows another sentence than on Windows. They cover the errors kernel32 itself
//! sets. Their form is Windows': one sentence, a carriage return and a line feed.

use core::ffi::c_void;
use core::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BAD_LENGTH, ERROR_BROKEN_PIPE, ERROR_DIRECTORY, ERROR_DIR_NOT_EMPTY,
    ERROR_ENVVAR_NOT_FOUND, ERROR_FILENAME_EXCED_RANGE, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_ADDRESS, ERROR_INVALID_FLAGS, ERROR_INVALID_FUNCTION, ERROR_INVALID_HANDLE,
    ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER, ERROR_INVALID_USER_BUFFER, ERROR_LOCK_VIOLATION, ERROR_MOD_NOT_FOUND,
    ERROR_MR_MID_NOT_FOUND, ERROR_NEGATIVE_SEEK, ERROR_NOACCESS, ERROR_NOT_ENOUGH_MEMORY, ERROR_NOT_LOCKED, ERROR_NOT_OWNER,
    ERROR_NO_MORE_FILES, ERROR_NO_MORE_ITEMS, ERROR_NO_UNICODE_TRANSLATION, ERROR_PATH_NOT_FOUND, ERROR_PROC_NOT_FOUND,
    ERROR_TOO_MANY_POSTS,
};
use windows_sys::Win32::System::Diagnostics::Debug::{FORMAT_MESSAGE_ALLOCATE_BUFFER, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS};

use crate::heap::{GetProcessHeap, HeapAlloc};
use crate::{not_implemented, set_last_error};

/// ASCII only.
const TEXTS: &[(u32, &str)] = &[
    (ERROR_INVALID_FUNCTION, "This operation does not exist or does not apply here."),
    (ERROR_FILE_NOT_FOUND, "There is no file with this name."),
    (ERROR_PATH_NOT_FOUND, "A directory in this path does not exist."),
    (ERROR_ACCESS_DENIED, "Permission for this was refused."),
    (ERROR_INVALID_HANDLE, "This handle is not open or is of the wrong kind."),
    (ERROR_NOT_ENOUGH_MEMORY, "There is too little memory for this."),
    (ERROR_BAD_LENGTH, "The length given does not fit this request."),
    (ERROR_NO_MORE_FILES, "The listing has no further files."),
    (ERROR_LOCK_VIOLATION, "Another lock covers this part of the file."),
    (ERROR_HANDLE_EOF, "The read started at or after the end of the file."),
    (ERROR_FILE_EXISTS, "A file with this name is already there."),
    (ERROR_INVALID_PARAMETER, "An argument has a value that is not allowed."),
    (ERROR_BROKEN_PIPE, "The other end of the pipe is closed."),
    (ERROR_INSUFFICIENT_BUFFER, "The buffer is too small for the result."),
    (ERROR_INVALID_NAME, "This is not a valid file or directory name."),
    (ERROR_MOD_NOT_FOUND, "No library with this name could be found."),
    (ERROR_PROC_NOT_FOUND, "The library has no function with this name."),
    (ERROR_NEGATIVE_SEEK, "The file position would be before the start of the file."),
    (ERROR_DIR_NOT_EMPTY, "The directory still has something in it."),
    (ERROR_NOT_LOCKED, "This part of the file was not locked."),
    (ERROR_ALREADY_EXISTS, "Something with this name exists already."),
    (ERROR_ENVVAR_NOT_FOUND, "No environment variable has this name."),
    (ERROR_FILENAME_EXCED_RANGE, "The name or path is too long."),
    (ERROR_NO_MORE_ITEMS, "There are no further items."),
    (ERROR_DIRECTORY, "This name does not lead to a directory."),
    (ERROR_NOT_OWNER, "The calling thread does not own this mutex."),
    (ERROR_TOO_MANY_POSTS, "The semaphore cannot count that high."),
    (ERROR_MR_MID_NOT_FOUND, "There is no message text for this number."),
    (ERROR_INVALID_ADDRESS, "This address range cannot be used that way."),
    (ERROR_NOACCESS, "Memory at this address cannot be read or written."),
    (ERROR_INVALID_FLAGS, "These flags are not allowed."),
    (ERROR_NO_UNICODE_TRANSLATION, "Some of the text has no form in the other character set."),
    (ERROR_INVALID_USER_BUFFER, "The buffer given for the data cannot be used."),
];

const LINE_END: &str = "\r\n";

/// The call SQLite makes: a system error's text in the default language, without
/// inserts, in a new block that the caller frees with LocalFree. Returns its length
/// without the NUL, or 0.
///
/// # Safety
/// With FORMAT_MESSAGE_ALLOCATE_BUFFER, `buffer` must point at a writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FormatMessageW(flags: u32, _source: *const c_void, id: u32, language: u32, buffer: *mut u16, size: u32, _arguments: *const c_void) -> u32 {
    if flags != FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS || language != 0 {
        not_implemented("kernel32.FormatMessageW with other flags or a language");
        return 0;
    }
    let Some((_, text)) = TEXTS.iter().find(|(error, _)| *error == id) else {
        // Windows may have a text for it.
        not_implemented("kernel32.FormatMessageW for an error without a text");
        set_last_error(ERROR_MR_MID_NOT_FOUND);
        return 0;
    };
    let length = text.len() + LINE_END.len();
    // `size` is the least to allocate.
    let units = (length + 1).max(size as usize);
    // On x86 the size in bytes may not fit.
    let block = units.checked_mul(2).map_or(ptr::null_mut(), |bytes| HeapAlloc(GetProcessHeap(), 0, bytes).cast::<u16>());
    if block.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    // SAFETY: the block holds the text, its line end and a NUL; caller contract.
    unsafe {
        for (i, byte) in text.bytes().chain(LINE_END.bytes()).chain([0]).enumerate() {
            *block.add(i) = u16::from(byte);
        }
        *buffer.cast::<*mut u16>() = block;
    }
    length as u32
}
