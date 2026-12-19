// SPDX-License-Identifier: GPL-3.0-or-later
//! A mock platform for nt unit tests. It refuses every fixed-address mapping, so
//! every image the loader maps takes the relocation path, and it records
//! protections, standard-stream writes and logs.

extern crate std;

use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::fmt;

use platform::{Error, GuestContext, GuestEntry, Platform, Protection, StdStream, SyscallFrame, GuestHandler};

pub const PAGE: usize = 0x1000;

#[derive(Default)]
pub struct MockPlatform {
    pub protects: RefCell<Vec<(usize, usize, Protection)>>,
    pub unmaps: RefCell<Vec<(usize, usize)>>,
    pub logs: RefCell<Vec<String>>,
    pub written: RefCell<Vec<(StdStream, Vec<u8>)>>,
    /// Whether the standard streams count as consoles.
    pub console: Cell<bool>,
}

impl Platform for MockPlatform {
    fn page_size(&self) -> usize {
        PAGE
    }

    fn map(&self, at: Option<usize>, len: usize, _prot: Protection) -> platform::Result<*mut u8> {
        if at.is_some() {
            // Every preferred base is "taken", so every load relocates.
            return Err(Error { code: 17 });
        }
        let layout = std::alloc::Layout::from_size_align(len, 0x10000).unwrap();
        // SAFETY: non-zero size. Leaked: tests are short-lived.
        let p = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!p.is_null());
        Ok(p)
    }

    fn protect(&self, addr: *mut u8, len: usize, prot: Protection) -> platform::Result<()> {
        self.protects.borrow_mut().push((addr as usize, len, prot));
        Ok(())
    }

    fn unmap(&self, addr: *mut u8, len: usize) -> platform::Result<()> {
        self.unmaps.borrow_mut().push((addr as usize, len));
        Ok(())
    }

    fn decommit(&self, addr: *mut u8, len: usize) -> platform::Result<()> {
        // SAFETY: tests pass ranges the mock mapped.
        unsafe { core::ptr::write_bytes(addr, 0, len) };
        self.protects.borrow_mut().push((addr as usize, len, Protection::NoAccess));
        Ok(())
    }

    fn std_is_console(&self, _: StdStream) -> bool {
        self.console.get()
    }

    fn write_std(&self, stream: StdStream, bytes: &[u8]) -> platform::Result<usize> {
        self.written.borrow_mut().push((stream, bytes.to_vec()));
        Ok(bytes.len())
    }

    fn log(&self, args: fmt::Arguments<'_>) {
        self.logs.borrow_mut().push(alloc::format!("{args}"));
    }

    fn exit(&self, code: u32) -> ! {
        panic!("exit({code})")
    }

    fn run_guest(&self, _: GuestEntry, _: &'static mut dyn GuestHandler) -> ! {
        panic!("run_guest")
    }
}

/// A system call with its arguments held in a list.
#[derive(Default)]
pub struct Call {
    pub number: u32,
    pub args: Vec<u64>,
    /// The registers the call sees, and what the handler resumed with, if anything.
    pub regs: GuestContext,
    pub resumed: Option<GuestContext>,
}

impl SyscallFrame for Call {
    fn context(&self) -> GuestContext {
        self.regs
    }

    fn set_context(&mut self, context: &GuestContext) {
        self.resumed = Some(*context);
    }

    fn number(&self) -> u32 {
        self.number
    }

    fn arg(&self, index: usize) -> u64 {
        self.args.get(index).copied().unwrap_or(0)
    }
}
