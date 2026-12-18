// SPDX-License-Identifier: GPL-3.0-or-later
//! NT system call dispatch.
//!
//! Every guest system call lands in [`Nt::syscall`] with Bathyal's call number (see
//! [`crate::abi`]). Unknown numbers and unsupported argument combinations are logged
//! and fail with `STATUS_NOT_IMPLEMENTED`.
//!
//! Guest pointers are used directly: guest and Bathyal share one address space. They
//! are not yet validated; a bad pointer faults in Bathyal. M2 adds probing so it
//! becomes `STATUS_ACCESS_VIOLATION` instead.

use alloc::vec::Vec;
use core::slice;

use platform::{Platform, StdStream, SyscallFrame, SyscallHandler};
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
    STATUS_SUCCESS,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::abi;
use crate::handles::{Handles, Object, CURRENT_PROCESS};

pub struct Nt<P: Platform + 'static> {
    platform: &'static P,
    handles: Handles,
}

impl<P: Platform> Nt<P> {
    pub fn new(platform: &'static P, handles: Handles) -> Self {
        Self { platform, handles }
    }

    fn not_implemented(&self, what: core::fmt::Arguments<'_>) -> NTSTATUS {
        self.platform.log(format_args!("{what}: STATUS_NOT_IMPLEMENTED"));
        STATUS_NOT_IMPLEMENTED
    }

    /// NtTerminateProcess(ProcessHandle, ExitStatus)
    fn terminate_process(&mut self, process: u64, status: u32) -> NTSTATUS {
        match process {
            CURRENT_PROCESS => self.platform.exit(status),
            // A null handle ends every other thread of the current process. M1 has one.
            0 => STATUS_SUCCESS,
            _ => self.not_implemented(format_args!("NtTerminateProcess on handle {process:#x}")),
        }
    }

    /// NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
    /// Length, ByteOffset, Key)
    fn write_file(&mut self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (handle, event, apc, iosb, buffer, length, offset) = (f.arg(0), f.arg(1), f.arg(2), f.arg(4), f.arg(5), f.arg(6) as u32, f.arg(7));
        if event != 0 || apc != 0 || offset != 0 {
            return self.not_implemented(format_args!("NtWriteFile with event, APC or byte offset"));
        }
        let Some(Object::Std(stream)) = self.handles.get(handle) else {
            return STATUS_INVALID_HANDLE;
        };
        if iosb == 0 || (buffer == 0 && length != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: guest pointer and length; see the module note on validation.
        let bytes = unsafe { guest_slice(buffer, length as usize) };
        let (status, written) = match self.platform.write_std(stream, bytes) {
            Ok(n) => (STATUS_SUCCESS, n),
            Err(e) => {
                self.platform.log(format_args!("NtWriteFile to {stream:?} failed: {e}"));
                (windows_sys::Win32::Foundation::STATUS_UNEXPECTED_IO_ERROR, 0)
            }
        };
        // SAFETY: guest pointer; see the module note on validation.
        unsafe { complete(iosb, status, written) };
        status
    }

    /// NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
    /// IoControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength)
    fn device_io_control(&mut self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (handle, iosb, code, input, input_len) = (f.arg(0), f.arg(4), f.arg(5) as u32, f.arg(6), f.arg(7) as u32);
        let Some(Object::Std(stream)) = self.handles.get(handle) else {
            return STATUS_INVALID_HANDLE;
        };
        if code != abi::IOCTL_BATHYAL_CONSOLE_WRITE {
            return self.not_implemented(format_args!("NtDeviceIoControlFile code {code:#x}"));
        }
        // Observed on Windows: console writes to a file or pipe fail with
        // ERROR_INVALID_FUNCTION, which is STATUS_INVALID_DEVICE_REQUEST.
        if stream == StdStream::Input || !self.platform.std_is_console(stream) {
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        if iosb == 0 || input_len % 2 != 0 || (input == 0 && input_len != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: guest pointer and length; see the module note on validation.
        let units: Vec<u16> = unsafe { guest_slice(input, input_len as usize) }
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let mut utf8 = alloc::string::String::with_capacity(units.len());
        utf8.extend(char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)));
        let status = match self.platform.write_std(stream, utf8.as_bytes()) {
            Ok(_) => STATUS_SUCCESS,
            Err(e) => {
                self.platform.log(format_args!("console write to {stream:?} failed: {e}"));
                windows_sys::Win32::Foundation::STATUS_UNEXPECTED_IO_ERROR
            }
        };
        let consumed = if status == STATUS_SUCCESS { input_len as usize } else { 0 };
        // SAFETY: guest pointer; see the module note on validation.
        unsafe { complete(iosb, status, consumed) };
        status
    }
}

impl<P: Platform> SyscallHandler for Nt<P> {
    fn syscall(&mut self, f: &dyn SyscallFrame) -> u64 {
        let status = match f.number() {
            abi::NT_TERMINATE_PROCESS => self.terminate_process(f.arg(0), f.arg(1) as u32),
            abi::NT_WRITE_FILE => self.write_file(f),
            abi::NT_DEVICE_IO_CONTROL_FILE => self.device_io_control(f),
            n => self.not_implemented(format_args!("system call {n:#x}")),
        };
        // NTSTATUS is 32 bits; the guest reads eax.
        status as u32 as u64
    }
}

unsafe fn guest_slice<'a>(addr: u64, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    // SAFETY: the caller vouches for the guest range.
    unsafe { slice::from_raw_parts(addr as *const u8, len) }
}

unsafe fn complete(iosb: u64, status: NTSTATUS, information: usize) {
    let iosb = iosb as *mut IO_STATUS_BLOCK;
    // SAFETY: the caller vouches for the guest pointer.
    unsafe {
        (*iosb).Anonymous.Status = status;
        (*iosb).Information = information;
    }
}
