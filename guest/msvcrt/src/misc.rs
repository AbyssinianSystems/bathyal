// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! errno, the runtime's internal locks, locale queries, environment, time, threads,
//! assertions, and the functions programs import that Bathyal does not support yet.
//!
//! Original, from Microsoft's C runtime documentation. The environment
//! can be read but not changed. Locale is always "C".

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU8, Ordering};

use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::System::Threading::CRITICAL_SECTION;

use crate::not_implemented;

#[cfg_attr(target_arch = "x86", link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn TlsAlloc() -> u32;
    fn TlsGetValue(index: u32) -> *mut c_void;
    fn GetLastError() -> u32;
    fn SetLastError(error: u32);
    fn TlsSetValue(index: u32, value: *const c_void) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn GetSystemTimeAsFileTime(out: *mut FILETIME);
    fn InitializeCriticalSection(section: *mut CRITICAL_SECTION);
    fn EnterCriticalSection(section: *mut CRITICAL_SECTION);
    fn LeaveCriticalSection(section: *mut CRITICAL_SECTION);
    fn CreateThread(security: *const c_void, stack: usize, start: usize, argument: *mut c_void, flags: u32, id: *mut u32) -> HANDLE;
    fn ExitThread(code: u32) -> !;
    fn GetEnvironmentStringsW() -> *mut u16;
    fn FreeEnvironmentStringsW(block: *const u16) -> i32;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn GetFileAttributesExW(name: *const u16, level: i32, info: *mut c_void) -> i32;
    fn GetFullPathNameW(name: *const u16, length: u32, buffer: *mut u16, file_part: *mut *mut u16) -> u32;
}

use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, WIN32_FILE_ATTRIBUTE_DATA};

/// 1970-01-01 as a FILETIME.
const UNIX_EPOCH_AS_FILETIME: i64 = 116_444_736_000_000_000;

const FILE_ATTRIBUTE_READONLY: u32 = windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;

pub const EBADF: i32 = 9;
pub const EINVAL: i32 = 22;
/// EOVERFLOW, as MinGW's errno.h numbers it.
#[cfg(target_arch = "x86")]
const EOVERFLOW: i32 = 132;
pub const ERANGE: i32 = 34;

// ---- errno, per thread ----

/// TLS index of each thread's errno block, allocated on first use.
static ERRNO_INDEX: AtomicU32 = AtomicU32::new(u32::MAX);

fn errno_slot() -> *mut i32 {
    let mut index = ERRNO_INDEX.load(Ordering::Acquire);
    if index == u32::MAX {
        // SAFETY: plain kernel32 call.
        let new = unsafe { TlsAlloc() };
        index = match ERRNO_INDEX.compare_exchange(u32::MAX, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => new,
            Err(existing) => existing,
        };
    }
    // TlsGetValue clears the last error on success. Reading errno must not: MinGW's
    // printf reads errno on every call, and on Windows the last error survives it
    // (bad_pointers: GetLastError after printf and a successful WriteFile).
    // SAFETY: a valid TLS index; the block lives as long as the thread.
    keep_last_error(|| unsafe {
        let mut slot = TlsGetValue(index).cast::<i32>();
        if slot.is_null() {
            slot = crate::heap::alloc(8, true).cast();
            TlsSetValue(index, slot.cast());
        }
        slot
    })
}

/// Run `f` and put the thread's last error back afterwards, for msvcrt work the
/// caller does not see on Windows (per-thread data, setup done before main there).
pub fn keep_last_error<T>(f: impl FnOnce() -> T) -> T {
    // SAFETY: plain kernel32 calls.
    let last_error = unsafe { GetLastError() };
    let result = f();
    // SAFETY: plain kernel32 call.
    unsafe { SetLastError(last_error) };
    result
}

pub fn set_errno(value: i32) {
    // SAFETY: this thread's errno block.
    unsafe { *errno_slot() = value };
}

#[unsafe(no_mangle)]
pub extern "C" fn _errno() -> *mut i32 {
    errno_slot()
}

// ---- the runtime's numbered locks (_lock, _unlock) ----

const LOCKS: usize = 64;
/// 0 uninitialized, 1 initializing, 2 ready.
static LOCK_STATE: [AtomicU8; LOCKS] = [const { AtomicU8::new(0) }; LOCKS];
static mut LOCK_SECTIONS: [CRITICAL_SECTION; LOCKS] = unsafe { core::mem::zeroed() };

fn section(number: i32) -> Option<*mut CRITICAL_SECTION> {
    let n = usize::try_from(number).ok().filter(|&n| n < LOCKS)?;
    // SAFETY: an element of a static array.
    let cs = unsafe { (&raw mut LOCK_SECTIONS).cast::<CRITICAL_SECTION>().add(n) };
    loop {
        match LOCK_STATE[n].compare_exchange(0, 1, Ordering::Acquire, Ordering::Acquire) {
            Ok(_) => {
                // SAFETY: only this thread initializes it.
                unsafe { InitializeCriticalSection(cs) };
                LOCK_STATE[n].store(2, Ordering::Release);
                return Some(cs);
            }
            Err(2) => return Some(cs),
            Err(_) => core::hint::spin_loop(),
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _lock(number: i32) {
    if let Some(cs) = section(number) {
        // SAFETY: an initialized section.
        unsafe { EnterCriticalSection(cs) };
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _unlock(number: i32) {
    if let Some(cs) = section(number) {
        // SAFETY: an initialized section this thread holds.
        unsafe { LeaveCriticalSection(cs) };
    }
}

// ---- locale: always "C" ----

/// struct lconv, as the C standard defines it.
#[repr(C)]
pub struct Lconv {
    decimal_point: *const u8,
    thousands_sep: *const u8,
    grouping: *const u8,
    int_curr_symbol: *const u8,
    currency_symbol: *const u8,
    mon_decimal_point: *const u8,
    mon_thousands_sep: *const u8,
    mon_grouping: *const u8,
    positive_sign: *const u8,
    negative_sign: *const u8,
    int_frac_digits: u8,
    frac_digits: u8,
    p_cs_precedes: u8,
    p_sep_by_space: u8,
    n_cs_precedes: u8,
    n_sep_by_space: u8,
    p_sign_posn: u8,
    n_sign_posn: u8,
}

// SAFETY: read-only after construction.
unsafe impl Sync for Lconv {}

const NO_VALUE: u8 = 127; // CHAR_MAX
static C_LCONV: Lconv = Lconv {
    decimal_point: c".".as_ptr().cast(),
    thousands_sep: c"".as_ptr().cast(),
    grouping: c"".as_ptr().cast(),
    int_curr_symbol: c"".as_ptr().cast(),
    currency_symbol: c"".as_ptr().cast(),
    mon_decimal_point: c"".as_ptr().cast(),
    mon_thousands_sep: c"".as_ptr().cast(),
    mon_grouping: c"".as_ptr().cast(),
    positive_sign: c"".as_ptr().cast(),
    negative_sign: c"".as_ptr().cast(),
    int_frac_digits: NO_VALUE,
    frac_digits: NO_VALUE,
    p_cs_precedes: NO_VALUE,
    p_sep_by_space: NO_VALUE,
    n_cs_precedes: NO_VALUE,
    n_sep_by_space: NO_VALUE,
    p_sign_posn: NO_VALUE,
    n_sign_posn: NO_VALUE,
};

#[unsafe(no_mangle)]
pub extern "C" fn localeconv() -> *const Lconv {
    &C_LCONV
}

/// The "C" locale has no code page.
#[unsafe(no_mangle)]
pub extern "C" fn ___lc_codepage_func() -> u32 {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn ___mb_cur_max_func() -> i32 {
    1
}

/// `__mb_cur_max`, the data export 32-bit programs read instead of calling
/// ___mb_cur_max_func: 1 in the "C" locale.
#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)]
pub static __mb_cur_max: i32 = 1;

/// Only the "C" locale, msvcrt's default: a query (`locale` null) or a request for
/// "C" returns "C". Anything else is not implemented and returns null, as for a
/// locale msvcrt does not know.
///
/// # Safety
/// `locale` must be null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn setlocale(_category: i32, locale: *const u8) -> *const u8 {
    // SAFETY: caller contract.
    if locale.is_null() || unsafe { *locale == b'C' && *locale.add(1) == 0 } {
        return c"C".as_ptr().cast();
    }
    not_implemented("msvcrt.setlocale");
    ptr::null()
}

// ---- environment, process, time ----

static ENVIRONMENT: AtomicPtr<*mut u8> = AtomicPtr::new(ptr::null_mut());

/// The environment as `NAME=VALUE` strings and a null, made once and kept. Null if
/// there is no memory. Like arguments, characters beyond ASCII become '?'.
pub fn environment() -> *mut *mut u8 {
    let kept = ENVIRONMENT.load(Ordering::Acquire);
    if !kept.is_null() {
        return kept;
    }
    // SAFETY: the block is a list of NUL-terminated strings that ends in an empty one.
    // The strings and the array are new and sized for it.
    unsafe {
        let block = GetEnvironmentStringsW();
        if block.is_null() {
            return ptr::null_mut();
        }
        let (mut length, mut count) = (0, 0);
        while *block.add(length) != 0 {
            while *block.add(length) != 0 {
                length += 1;
            }
            length += 1;
            count += 1;
        }
        let strings = crate::heap::alloc(length + 1, false).cast::<u8>();
        let list = crate::heap::alloc((count + 1) * size_of::<*mut u8>(), false).cast::<*mut u8>();
        if strings.is_null() || list.is_null() {
            return ptr::null_mut();
        }
        let mut n = 0;
        for i in 0..length {
            let unit = *block.add(i);
            if i == 0 || *block.add(i - 1) == 0 {
                *list.add(n) = strings.add(i);
                n += 1;
            }
            *strings.add(i) = if unit < 0x80 { unit as u8 } else { b'?' };
        }
        *list.add(count) = ptr::null_mut();
        FreeEnvironmentStringsW(block);
        // A thread that made one at the same time wins; this copy is then unused.
        match ENVIRONMENT.compare_exchange(ptr::null_mut(), list, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => list,
            Err(first) => first,
        }
    }
}

/// # Safety
/// `name` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getenv(name: *const u8) -> *mut u8 {
    let list = environment();
    if list.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: caller contract; the list ends in a null and holds NUL-terminated strings.
    unsafe {
        let mut entry = list;
        while !(*entry).is_null() {
            let mut i = 0;
            while *name.add(i) != 0 && (*name.add(i)).eq_ignore_ascii_case(&*(*entry).add(i)) {
                i += 1;
            }
            if i != 0 && *name.add(i) == 0 && *(*entry).add(i) == b'=' {
                return (*entry).add(i + 1);
            }
            entry = entry.add(1);
        }
    }
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn _putenv(_assignment: *const u8) -> i32 {
    not_implemented("msvcrt._putenv");
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn _getpid() -> i32 {
    // SAFETY: plain kernel32 call.
    unsafe { GetCurrentProcessId() as i32 }
}

/// Seconds since 1970-01-01 UTC.
///
/// # Safety
/// `out` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _time64(out: *mut i64) -> i64 {
    let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // SAFETY: valid out pointer.
    unsafe { GetSystemTimeAsFileTime(&mut ft) };
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    let seconds = (ticks.saturating_sub(116_444_736_000_000_000) / 10_000_000) as i64;
    if !out.is_null() {
        // SAFETY: caller contract.
        unsafe { *out = seconds };
    }
    seconds
}

#[unsafe(no_mangle)]
pub extern "C" fn _localtime64(_time: *const i64) -> *mut c_void {
    not_implemented("msvcrt._localtime64 (no time zones yet)");
    ptr::null_mut()
}

/// x86 msvcrt's `time`, with a 32-bit time_t (`_time32`; MinGW's i686 default):
/// seconds since 1970, or -1 past 2038.
///
/// # Safety
/// `out` must be null or writable.
#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn time(out: *mut i32) -> i32 {
    // SAFETY: a null out pointer is allowed.
    let seconds = i32::try_from(unsafe { _time64(ptr::null_mut()) }).unwrap_or(-1);
    if !out.is_null() {
        // SAFETY: caller contract.
        unsafe { *out = seconds };
    }
    seconds
}

/// x86 msvcrt's `localtime` (`_localtime32`).
#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub extern "C" fn localtime(_time: *const i32) -> *mut c_void {
    not_implemented("msvcrt.localtime (no time zones yet)");
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn strftime(_out: *mut u8, _max: usize, _format: *const u8, _time: *const c_void) -> usize {
    not_implemented("msvcrt.strftime");
    0
}

/// Threads through CreateThread; the start routine's convention is the same on x64.
///
/// # Safety
/// `start` must be a thread start routine.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _beginthreadex(security: *const c_void, stack: u32, start: usize, argument: *mut c_void, flags: u32, id: *mut u32) -> usize {
    // SAFETY: caller contract.
    unsafe { CreateThread(security, stack as usize, start, argument, flags, id) as usize }
}

#[unsafe(no_mangle)]
pub extern "C" fn _endthreadex(code: u32) -> ! {
    // SAFETY: plain kernel32 call.
    unsafe { ExitThread(code) }
}

/// # Safety
/// The strings must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _assert(expression: *const u8, file: *const u8, line: u32) -> ! {
    // SAFETY: caller contract.
    unsafe { crate::stdio::report_assertion(expression, file, line) };
    crate::abort()
}

/// Whether a file exists (mode 0) and, for mode 2 or 6, is not read-only.
///
/// # Safety
/// `path` must be a NUL-terminated UTF-16 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _waccess(path: *const u16, mode: i32) -> i32 {
    if mode & !6 != 0 {
        set_errno(EINVAL);
        return -1;
    }
    // SAFETY: caller contract.
    let attributes = unsafe { GetFileAttributesW(path) };
    if attributes == u32::MAX {
        set_errno(ENOENT);
        return -1;
    }
    if mode & 2 != 0 && attributes & FILE_ATTRIBUTE_READONLY != 0 {
        set_errno(EACCES);
        return -1;
    }
    0
}

/// msvcrt's `struct _stat64`.
#[repr(C)]
pub struct Stat64 {
    dev: u32,
    ino: u16,
    mode: u16,
    nlink: i16,
    uid: i16,
    gid: i16,
    rdev: u32,
    size: i64,
    atime: i64,
    mtime: i64,
    ctime: i64,
}

const _: () = assert!(size_of::<Stat64>() == 56);

/// msvcrt's `struct _stat32`: a 32-bit size and 32-bit times. Layout checked with
/// offsetof against MinGW's header.
#[cfg(target_arch = "x86")]
#[repr(C)]
pub struct Stat32 {
    dev: u32,
    ino: u16,
    mode: u16,
    nlink: i16,
    uid: i16,
    gid: i16,
    rdev: u32,
    size: i32,
    atime: i32,
    mtime: i32,
    ctime: i32,
}

#[cfg(target_arch = "x86")]
const _: () = assert!(size_of::<Stat32>() == 36 && core::mem::offset_of!(Stat32, size) == 20);

/// x86 msvcrt's `_wstat` (`_wstat32`): `_wstat64`, narrowed. A size or time that
/// does not fit fails with EOVERFLOW. Not checked against Windows for such files.
///
/// # Safety
/// As for `_wstat64`.
#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _wstat(path: *const u16, buf: *mut Stat32) -> i32 {
    // SAFETY: all-zero is a valid Stat64.
    let mut s: Stat64 = unsafe { core::mem::zeroed() };
    // SAFETY: caller contract.
    if unsafe { _wstat64(path, &mut s) } != 0 {
        return -1;
    }
    let narrow = |v: i64| i32::try_from(v).ok();
    let (Some(size), Some(atime), Some(mtime), Some(ctime)) = (narrow(s.size), narrow(s.atime), narrow(s.mtime), narrow(s.ctime)) else {
        set_errno(EOVERFLOW);
        return -1;
    };
    // SAFETY: caller contract.
    unsafe {
        buf.write(Stat32 { dev: s.dev, ino: s.ino, mode: s.mode, nlink: s.nlink, uid: s.uid, gid: s.gid, rdev: s.rdev, size, atime, mtime, ctime });
    }
    0
}

const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;

/// A file's status by name, as msvcrt reports it (tests/programs/crt_stat.c): read
/// and write bits for everyone unless read-only, execute bits on directories and on
/// .exe, .com, .bat and .cmd files, the drive number in `dev` and `rdev`, and
/// FILETIMEs as Unix seconds. Wildcards and a trailing separator (except on a
/// root) do not name a file.
///
/// # Safety
/// `path` must be a NUL-terminated UTF-16 string; `buf` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _wstat64(path: *const u16, buf: *mut Stat64) -> i32 {
    // SAFETY: caller contract.
    let name = unsafe { core::slice::from_raw_parts(path, crate::string::wcslen(path)) };
    let separator = |c: u16| c == u16::from(b'\\') || c == u16::from(b'/');
    let root = name.len() == 1 || (name.len() == 3 && name[1] == u16::from(b':'));
    let bad = name.is_empty()
        || name.iter().any(|&c| c == u16::from(b'*') || c == u16::from(b'?'))
        || (name.last().is_some_and(|&c| separator(c)) && !root);
    let mut data = WIN32_FILE_ATTRIBUTE_DATA {
        dwFileAttributes: 0,
        ftCreationTime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
        ftLastAccessTime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
        ftLastWriteTime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
        nFileSizeHigh: 0,
        nFileSizeLow: 0,
    };
    // SAFETY: caller contract; `data` is the standard level's struct.
    if bad || unsafe { GetFileAttributesExW(path, 0, (&mut data as *mut WIN32_FILE_ATTRIBUTE_DATA).cast()) } == 0 {
        set_errno(ENOENT);
        return -1;
    }
    let directory = data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    let mut mode = if directory { S_IFDIR | 0o555 } else { S_IFREG | 0o444 };
    if data.dwFileAttributes & FILE_ATTRIBUTE_READONLY == 0 {
        mode |= 0o222;
    }
    let lower = |c: u16| if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c };
    let executable = [".exe", ".com", ".bat", ".cmd"].iter().any(|ext| {
        name.len() >= 4 && name[name.len() - 4..].iter().zip(ext.bytes()).all(|(&c, e)| lower(c) == u16::from(e))
    });
    if !directory && executable {
        mode |= 0o111;
    }
    // The drive number (A: is 0) of the full path; 0 for others, such as UNC names.
    let mut full = [0u16; 262];
    // SAFETY: `full` holds 262 units.
    let n = unsafe { GetFullPathNameW(path, full.len() as u32, full.as_mut_ptr(), ptr::null_mut()) } as usize;
    let drive = if n >= 2 && full[1] == u16::from(b':') { u32::from(lower(full[0]).wrapping_sub(u16::from(b'a'))) } else { 0 };
    let seconds = |t: FILETIME| ((i64::from(t.dwHighDateTime) << 32 | i64::from(t.dwLowDateTime)) - UNIX_EPOCH_AS_FILETIME).div_euclid(10_000_000);
    // SAFETY: caller contract.
    unsafe {
        *buf = Stat64 {
            dev: drive,
            ino: 0,
            mode,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: drive,
            size: i64::from(data.nFileSizeHigh) << 32 | i64::from(data.nFileSizeLow),
            atime: seconds(data.ftLastAccessTime),
            mtime: seconds(data.ftLastWriteTime),
            ctime: seconds(data.ftCreationTime),
        };
    }
    0
}

/// Narrow names are ASCII until code pages exist.
///
/// # Safety
/// `path` must be a NUL-terminated string; `buf` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _stat64(path: *const u8, buf: *mut Stat64) -> i32 {
    let mut wide = [0u16; 261];
    for (i, w) in wide.iter_mut().enumerate() {
        // SAFETY: caller contract; stops at the NUL.
        let b = unsafe { *path.add(i) };
        if b >= 0x80 {
            not_implemented("msvcrt._stat64: a name beyond ASCII");
            set_errno(EINVAL);
            return -1;
        }
        *w = u16::from(b);
        if b == 0 {
            // SAFETY: `wide` is NUL-terminated.
            return unsafe { _wstat64(wide.as_ptr(), buf) };
        }
    }
    set_errno(ENOENT);
    -1
}

/// Narrow names are ASCII until code pages exist.
///
/// # Safety
/// `path` must be a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _access(path: *const u8, mode: i32) -> i32 {
    let mut wide = [0u16; 261];
    for (i, w) in wide.iter_mut().enumerate() {
        // SAFETY: caller contract; stops at the NUL.
        let b = unsafe { *path.add(i) };
        if b >= 0x80 {
            not_implemented("msvcrt._access: a name beyond ASCII");
            set_errno(EINVAL);
            return -1;
        }
        *w = u16::from(b);
        if b == 0 {
            // SAFETY: `wide` is NUL-terminated.
            return unsafe { _waccess(wide.as_ptr(), mode) };
        }
    }
    set_errno(ENOENT);
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn strerror(_errnum: i32) -> *const u8 {
    not_implemented("msvcrt.strerror");
    c"Unknown error".as_ptr().cast()
}

#[unsafe(no_mangle)]
pub extern "C" fn system(_command: *const u8) -> i32 {
    not_implemented("msvcrt.system");
    -1
}

macro_rules! unsupported {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty = $value:expr;)*) => {$(
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($($arg: $ty),*) -> $ret {
            $(let _ = $arg;)*
            not_implemented(concat!("msvcrt.", stringify!($name)));
            $value
        }
    )*};
}

unsupported! {
    _wpopen(command: *const u16, mode: *const u16) -> *mut c_void = ptr::null_mut();
    _pclose(stream: *mut c_void) -> i32 = -1;
    _unlink(path: *const u8) -> i32 = -1;
    _wunlink(path: *const u16) -> i32 = -1;
    _wmkdir(path: *const u16) -> i32 = -1;
    _wchmod(path: *const u16, mode: i32) -> i32 = -1;
    _fstat64(fd: i32, buf: *mut c_void) -> i32 = -1;
    _findfirst64(pattern: *const u8, data: *mut c_void) -> isize = -1;
    _findnext64(handle: isize, data: *mut c_void) -> i32 = -1;
    _findclose(handle: isize) -> i32 = -1;
    _fullpath(out: *mut u8, path: *const u8, size: usize) -> *mut u8 = ptr::null_mut();
    _wfullpath(out: *mut u16, path: *const u16, size: usize) -> *mut u16 = ptr::null_mut();
}

// x86 msvcrt's 32-bit-time versions (`_finddata32_t`).
#[cfg(target_arch = "x86")]
unsupported! {
    _findfirst(pattern: *const u8, data: *mut c_void) -> isize = -1;
    _findnext(handle: isize, data: *mut c_void) -> i32 = -1;
}
