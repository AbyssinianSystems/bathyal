// SPDX-License-Identifier: GPL-3.0-or-later
//! The platform trait.
//!
//! The NT personality (`nt/`) reaches the machine only through [`Platform`]. The Linux
//! userspace backend implements it first; Bathyal's own kernel implements it later.
//! This crate is `no_std` so the same trait compiles into that kernel.
//!
//! Milestone 1 needs: map memory with protections, change protections, run guest code
//! with GS pointing at a TEB, deliver guest system calls to a handler, write to the
//! standard streams, log, and exit.

#![no_std]

use core::fmt;

/// Page protection for a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    NoAccess,
    ReadOnly,
    ReadWrite,
    ReadExecute,
    ReadWriteExecute,
}

/// A host error, carrying the backend's native error number for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub code: i32,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host error {}", self.code)
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// The host's standard streams, which back the guest's standard handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdStream {
    Input,
    Output,
    Error,
}

/// Where a guest thread starts.
#[derive(Clone, Copy, Debug)]
pub struct GuestEntry {
    /// Address of the first guest instruction.
    pub entry: u64,
    /// Initial stack pointer. Must be 16-byte aligned minus 8, as if `entry` had been called.
    pub stack_pointer: u64,
    /// Value for the GS base: the guest thread's TEB.
    pub teb: u64,
    /// First integer argument (`rcx`).
    pub arg0: u64,
}

/// One guest system call, as the guest's `syscall` instruction left it.
///
/// Arguments follow the Windows x64 system call convention: the first four in `r10`,
/// `rdx`, `r8`, `r9`, the rest on the guest stack. The backend hides where they live.
pub trait SyscallFrame {
    /// The system call number from `eax`.
    fn number(&self) -> u32;
    /// Argument `index`, counted from zero.
    fn arg(&self, index: usize) -> u64;
}

/// What kind of processor fault guest code took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    AccessViolation,
    IllegalInstruction,
    IntegerDivideByZero,
    Breakpoint,
    /// Anything else, with the backend's native fault number.
    Other(i32),
}

/// A processor fault in guest code.
#[derive(Clone, Copy, Debug)]
pub struct GuestFault {
    pub kind: FaultKind,
    /// Address of the faulting instruction.
    pub pc: u64,
    /// The inaccessible address, for access violations.
    pub address: u64,
}

/// Receives what guest code raises: system calls and faults.
pub trait GuestHandler {
    /// A system call. Returns the NTSTATUS the guest sees in `rax`.
    fn syscall(&mut self, frame: &dyn SyscallFrame) -> u64;

    /// A fault in guest code. Until structured exceptions exist (M2), this ends the
    /// process.
    fn fault(&mut self, fault: &GuestFault) -> !;
}

pub trait Platform {
    /// Size of a page in bytes.
    fn page_size(&self) -> usize;

    /// Map `len` bytes of zeroed memory with `prot`. With `at`, the mapping must land
    /// exactly there or fail without disturbing existing mappings.
    fn map(&self, at: Option<usize>, len: usize, prot: Protection) -> Result<*mut u8>;

    /// Change the protection of a range previously returned by [`Platform::map`].
    fn protect(&self, addr: *mut u8, len: usize, prot: Protection) -> Result<()>;

    /// Release a mapped range entirely. Any part of a mapping may be released.
    fn unmap(&self, addr: *mut u8, len: usize) -> Result<()>;

    /// Discard a mapped range's contents and make it inaccessible, keeping the
    /// address range reserved. Making it accessible again yields zeroed pages.
    fn decommit(&self, addr: *mut u8, len: usize) -> Result<()>;

    /// Whether a standard stream is an interactive console (terminal) rather than a
    /// file or pipe.
    fn std_is_console(&self, stream: StdStream) -> bool;

    /// Write bytes to a standard stream. Returns the number of bytes written.
    fn write_std(&self, stream: StdStream, bytes: &[u8]) -> Result<usize>;

    /// Diagnostic log for Bathyal itself, never seen by the guest.
    fn log(&self, args: fmt::Arguments<'_>);

    /// End the process with `code`.
    fn exit(&self, code: u32) -> !;

    /// Point GS at `entry.teb`, switch to the guest stack and jump to the guest. Every
    /// guest system call and fault on this thread goes to `handler`. Does not return: the guest
    /// leaves by a system call that ends the process.
    fn run_guest(&self, entry: GuestEntry, handler: &'static mut dyn GuestHandler) -> !;
}
