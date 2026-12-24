// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Functions the official sqlite3.exe imports but does not call in any test yet. Each
//! logs STATUS_NOT_IMPLEMENTED and fails as its documentation describes, so the
//! program loads and a call that matters shows up in the log.

use core::ffi::c_void;
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{FALSE, HANDLE, INVALID_HANDLE_VALUE};

use crate::not_implemented;

/// `name(arguments) -> result = value`: log the call and return the value.
macro_rules! stubs {
    ($($(#[$attribute:meta])* $name:ident($($argument:ident: $kind:ty),*) $(-> $result:ty = $value:expr)?;)*) => {$(
        $(#[$attribute])*
        #[allow(clippy::too_many_arguments, clippy::not_unsafe_ptr_arg_deref)]
        #[unsafe(no_mangle)]
        pub extern "system" fn $name($($argument: $kind),*) $(-> $result)? {
            not_implemented(concat!("kernel32.", stringify!($name)));
            $($value)?
        }
    )*};
}

stubs! {
    /// The pointer comes back as it is: Windows scrambles it, and decoding undoes that.
    EncodePointer(pointer: *const c_void) -> *mut c_void = pointer.cast_mut();
    RtlPcToFileHeader(_pc: *const c_void, _base: *mut *mut c_void) -> *mut c_void = ptr::null_mut();
    /// x64 programs unwind with RtlUnwindEx; the 32-bit kernel32 forwards this to ntdll.
    #[cfg(target_arch = "x86_64")]
    RtlUnwind(_frame: *const c_void, _target: *const c_void, _record: *const c_void, _value: *const c_void);
    TerminateProcess(_process: HANDLE, _code: u32) -> BOOL = FALSE;
    CreateProcessW(_name: *const u16, _command_line: *mut u16, _process: *const c_void, _thread: *const c_void, _inherit: BOOL, _flags: u32, _environment: *const c_void, _directory: *const u16, _startup: *const c_void, _information: *mut c_void) -> BOOL = FALSE;
    GetExitCodeProcess(_process: HANDLE, _code: *mut u32) -> BOOL = FALSE;
    ResumeThread(_thread: HANDLE) -> u32 = u32::MAX;
    GetCurrentThread() -> HANDLE = ptr::null_mut();
    IsDebuggerPresent() -> BOOL = FALSE;
    IsThreadAFiber() -> BOOL = FALSE;
    IsProcessorFeaturePresent(_feature: u32) -> BOOL = FALSE;
    /// 0 is EXCEPTION_CONTINUE_SEARCH.
    UnhandledExceptionFilter(_pointers: *const c_void) -> i32 = 0;
    OutputDebugStringW(_text: *const u16);
    SetEnvironmentVariableW(_name: *const u16, _value: *const u16) -> BOOL = FALSE;
    GetCurrentDirectoryW(_length: u32, _buffer: *mut u16) -> u32 = 0;
    DuplicateHandle(_from: HANDLE, _handle: HANDLE, _to: HANDLE, _new: *mut HANDLE, _access: u32, _inherit: BOOL, _options: u32) -> BOOL = FALSE;
    SetStdHandle(_which: u32, _handle: HANDLE) -> BOOL = FALSE;
    CreatePipe(_read: *mut HANDLE, _write: *mut HANDLE, _security: *const c_void, _size: u32) -> BOOL = FALSE;
    PeekNamedPipe(_pipe: HANDLE, _buffer: *mut c_void, _size: u32, _read: *mut u32, _available: *mut u32, _left: *mut u32) -> BOOL = FALSE;
    GetFileInformationByHandle(_file: HANDLE, _information: *mut c_void) -> BOOL = FALSE;
    SetFileAttributesW(_name: *const u16, _attributes: u32) -> BOOL = FALSE;
    FindFirstFileExW(_pattern: *const u16, _level: i32, _data: *mut c_void, _search: i32, _filter: *const c_void, _flags: u32) -> HANDLE = INVALID_HANDLE_VALUE;
    GetConsoleOutputCP() -> u32 = 0;
    ReadConsoleW(_console: HANDLE, _buffer: *mut c_void, _chars: u32, _read: *mut u32, _control: *const c_void) -> BOOL = FALSE;
    FileTimeToSystemTime(_time: *const c_void, _out: *mut c_void) -> BOOL = FALSE;
    SystemTimeToTzSpecificLocalTime(_zone: *const c_void, _utc: *const c_void, _local: *mut c_void) -> BOOL = FALSE;
    /// u32::MAX is TIME_ZONE_ID_INVALID.
    GetTimeZoneInformation(_zone: *mut c_void) -> u32 = u32::MAX;
    GetDateFormatW(_locale: u32, _flags: u32, _date: *const c_void, _format: *const u16, _out: *mut u16, _size: i32) -> i32 = 0;
    GetTimeFormatW(_locale: u32, _flags: u32, _time: *const c_void, _format: *const u16, _out: *mut u16, _size: i32) -> i32 = 0;
    CompareStringW(_locale: u32, _flags: u32, _a: *const u16, _a_length: i32, _b: *const u16, _b_length: i32) -> i32 = 0;
    GetLocaleInfoW(_locale: u32, _kind: u32, _out: *mut u16, _size: i32) -> i32 = 0;
    IsValidLocale(_locale: u32, _flags: u32) -> BOOL = FALSE;
    GetUserDefaultLCID() -> u32 = 0;
    EnumSystemLocalesW(_callback: *const c_void, _flags: u32) -> BOOL = FALSE;
}

/// Ends the thread, as it must, but frees no library.
#[unsafe(no_mangle)]
pub extern "system" fn FreeLibraryAndExitThread(_module: HANDLE, code: u32) -> ! {
    not_implemented("kernel32.FreeLibraryAndExitThread");
    crate::ExitThread(code)
}
