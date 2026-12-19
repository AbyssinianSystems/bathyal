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

use platform::{FaultKind, GuestFault, GuestHandler, Platform, StdStream, SyscallFrame};
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_BREAKPOINT, STATUS_ILLEGAL_INSTRUCTION, STATUS_INTEGER_DIVIDE_BY_ZERO,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
    STATUS_UNHANDLED_EXCEPTION,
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

    /// A guest DLL reports a call to a function Bathyal has not implemented.
    fn guest_not_implemented(&self, name: u64, len: usize) -> NTSTATUS {
        // SAFETY: guest pointer and length; see the module note on validation.
        let bytes = unsafe { guest_slice(name, len.min(256)) };
        let name = core::str::from_utf8(bytes).unwrap_or("(invalid name)");
        self.not_implemented(format_args!("guest {name}"))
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

impl<P: Platform> GuestHandler for Nt<P> {
    /// Stopgap until structured exceptions (M2): report the fault and end the
    /// process with its exception code, as an unhandled exception does on Windows.
    fn fault(&mut self, fault: &GuestFault) -> ! {
        let code = match fault.kind {
            FaultKind::AccessViolation => STATUS_ACCESS_VIOLATION,
            FaultKind::IllegalInstruction => STATUS_ILLEGAL_INSTRUCTION,
            FaultKind::IntegerDivideByZero => STATUS_INTEGER_DIVIDE_BY_ZERO,
            FaultKind::Breakpoint => STATUS_BREAKPOINT,
            FaultKind::Other(_) => STATUS_UNHANDLED_EXCEPTION,
        };
        self.platform.log(format_args!(
            "unhandled guest fault {:?} at pc {:#x}, address {:#x}: exiting with {:#x} (exception dispatch is not implemented)",
            fault.kind, fault.pc, fault.address, code as u32
        ));
        self.platform.exit(code as u32)
    }

    fn syscall(&mut self, f: &dyn SyscallFrame) -> u64 {
        let status = match f.number() {
            abi::NT_TERMINATE_PROCESS => self.terminate_process(f.arg(0), f.arg(1) as u32),
            abi::NT_WRITE_FILE => self.write_file(f),
            abi::NT_DEVICE_IO_CONTROL_FILE => self.device_io_control(f),
            abi::NT_BATHYAL_NOT_IMPLEMENTED => self.guest_not_implemented(f.arg(0), f.arg(1) as usize),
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

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;

    use platform::{StdStream, GuestHandler};
    use windows_sys::Win32::Foundation::{
        NTSTATUS, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
        STATUS_SUCCESS,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    use super::Nt;
    use crate::abi;
    use crate::handles::{Handles, Object};
    use crate::test_support::{Call, MockPlatform};

    /// An Nt with stdin, stdout and stderr at handles 4, 8 and 12.
    fn nt(console: bool) -> (Nt<MockPlatform>, &'static MockPlatform) {
        let platform: &'static MockPlatform = Box::leak(Box::default());
        platform.console.set(console);
        let mut handles = Handles::default();
        for s in [StdStream::Input, StdStream::Output, StdStream::Error] {
            handles.insert(Object::Std(s));
        }
        (Nt::new(platform, handles), platform)
    }

    fn call(nt: &mut Nt<MockPlatform>, number: u32, args: Vec<u64>) -> NTSTATUS {
        nt.syscall(&Call { number, args }) as u32 as NTSTATUS
    }

    fn iosb() -> Box<IO_STATUS_BLOCK> {
        Box::new(IO_STATUS_BLOCK { Anonymous: unsafe { core::mem::zeroed() }, Information: 0xdead })
    }

    fn write_file(nt: &mut Nt<MockPlatform>, handle: u64, iosb: &mut IO_STATUS_BLOCK, data: &[u8]) -> NTSTATUS {
        let args = vec![handle, 0, 0, 0, iosb as *mut _ as u64, data.as_ptr() as u64, data.len() as u64, 0, 0];
        call(nt, abi::NT_WRITE_FILE, args)
    }

    fn console_write(nt: &mut Nt<MockPlatform>, handle: u64, iosb: &mut IO_STATUS_BLOCK, text: &[u16]) -> NTSTATUS {
        let args = vec![handle, 0, 0, 0, iosb as *mut _ as u64, abi::IOCTL_BATHYAL_CONSOLE_WRITE as u64, text.as_ptr() as u64, 2 * text.len() as u64, 0, 0];
        call(nt, abi::NT_DEVICE_IO_CONTROL_FILE, args)
    }

    #[test]
    fn write_file_writes_bytes_and_fills_the_status_block() {
        let (mut nt, platform) = nt(false);
        let mut io = iosb();
        assert_eq!(write_file(&mut nt, 8, &mut io, b"hi"), STATUS_SUCCESS);
        assert_eq!(io.Information, 2);
        assert_eq!(unsafe { io.Anonymous.Status }, STATUS_SUCCESS);
        assert_eq!(*platform.written.borrow(), vec![(StdStream::Output, b"hi".to_vec())]);
    }

    #[test]
    fn write_file_on_bad_handles_is_invalid_handle() {
        let (mut nt, platform) = nt(false);
        for handle in [0, 2, 16, 0x1234, u64::MAX] {
            assert_eq!(write_file(&mut nt, handle, &mut iosb(), b"x"), STATUS_INVALID_HANDLE, "handle {handle:#x}");
        }
        assert!(platform.written.borrow().is_empty());
    }

    #[test]
    fn write_file_without_status_block_is_invalid_parameter() {
        let (mut nt, _) = nt(false);
        let args = vec![8, 0, 0, 0, 0, b"x".as_ptr() as u64, 1, 0, 0];
        assert_eq!(call(&mut nt, abi::NT_WRITE_FILE, args), STATUS_INVALID_PARAMETER);
    }

    #[test]
    fn write_file_with_byte_offset_is_logged_not_implemented() {
        let (mut nt, platform) = nt(false);
        let offset = 0i64;
        let mut io = iosb();
        let args = vec![8, 0, 0, 0, &mut *io as *mut _ as u64, b"x".as_ptr() as u64, 1, &offset as *const _ as u64, 0];
        assert_eq!(call(&mut nt, abi::NT_WRITE_FILE, args), STATUS_NOT_IMPLEMENTED);
        assert!(platform.logs.borrow()[0].contains("STATUS_NOT_IMPLEMENTED"));
    }

    #[test]
    fn console_write_to_a_pipe_is_invalid_device_request() {
        let (mut nt, platform) = nt(false);
        let text: Vec<u16> = "x".encode_utf16().collect();
        assert_eq!(console_write(&mut nt, 8, &mut iosb(), &text), STATUS_INVALID_DEVICE_REQUEST);
        assert!(platform.written.borrow().is_empty());
    }

    #[test]
    fn console_write_converts_utf16_to_utf8() {
        let (mut nt, platform) = nt(true);
        let text: Vec<u16> = "h\u{e9}\u{1f600}".encode_utf16().collect();
        let mut io = iosb();
        assert_eq!(console_write(&mut nt, 12, &mut io, &text), STATUS_SUCCESS);
        assert_eq!(io.Information, 2 * text.len());
        assert_eq!(*platform.written.borrow(), vec![(StdStream::Error, "h\u{e9}\u{1f600}".as_bytes().to_vec())]);
    }

    #[test]
    fn console_write_replaces_unpaired_surrogates() {
        let (mut nt, platform) = nt(true);
        assert_eq!(console_write(&mut nt, 8, &mut iosb(), &[0xd800, b'a' as u16]), STATUS_SUCCESS);
        assert_eq!(platform.written.borrow()[0].1, "\u{fffd}a".as_bytes());
    }

    #[test]
    fn console_write_to_standard_input_is_invalid_device_request() {
        let (mut nt, _) = nt(true);
        assert_eq!(console_write(&mut nt, 4, &mut iosb(), &[b'a' as u16]), STATUS_INVALID_DEVICE_REQUEST);
    }

    #[test]
    fn unknown_control_code_and_unknown_call_are_logged_not_implemented() {
        let (mut nt, platform) = nt(true);
        let mut io = iosb();
        let args = vec![8, 0, 0, 0, &mut *io as *mut _ as u64, 0x1234, 0, 0, 0, 0];
        assert_eq!(call(&mut nt, abi::NT_DEVICE_IO_CONTROL_FILE, args), STATUS_NOT_IMPLEMENTED);
        assert_eq!(call(&mut nt, 0x7777, vec![]), STATUS_NOT_IMPLEMENTED);
        let logs = platform.logs.borrow();
        assert_eq!(logs.len(), 2);
        assert!(logs[1].contains("0x7777"));
    }

    #[test]
    fn terminate_with_null_handle_returns_while_one_thread_runs() {
        let (mut nt, _) = nt(false);
        assert_eq!(call(&mut nt, abi::NT_TERMINATE_PROCESS, vec![0, 5]), STATUS_SUCCESS);
    }

    #[test]
    #[should_panic(expected = "exit(305419896)")]
    fn terminate_current_process_exits_with_the_full_code() {
        let (mut nt, _) = nt(false);
        call(&mut nt, abi::NT_TERMINATE_PROCESS, vec![u64::MAX, 0x1234_5678]);
    }
}
