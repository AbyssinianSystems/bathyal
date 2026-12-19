// SPDX-License-Identifier: GPL-3.0-or-later
//! A mock platform for nt unit tests. It refuses every fixed-address mapping, so
//! every image the loader maps takes the relocation path, and it records
//! protections, standard-stream writes and logs.

extern crate std;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use platform::{Error, GuestContext, GuestEntry, Platform, Protection, StdStream, SyscallFrame, GuestHandler};

/// A recorded list, shared between threads.
pub struct Record<T>(Mutex<Vec<T>>);

impl<T> Default for Record<T> {
    fn default() -> Self {
        Self(Mutex::new(Vec::new()))
    }
}

impl<T> Record<T> {
    pub fn borrow(&self) -> MutexGuard<'_, Vec<T>> {
        self.0.lock().unwrap()
    }

    pub fn borrow_mut(&self) -> MutexGuard<'_, Vec<T>> {
        self.0.lock().unwrap()
    }
}

pub const PAGE: usize = 0x1000;

#[derive(Default)]
pub struct MockPlatform {
    pub protects: Record<(usize, usize, Protection)>,
    pub unmaps: Record<(usize, usize)>,
    pub logs: Record<String>,
    pub written: Record<(StdStream, Vec<u8>)>,
    /// Whether the standard streams count as consoles.
    pub console: AtomicBool,
    /// Threads started with spawn_guest; nothing runs them.
    pub spawned: Record<GuestEntry>,
    /// What current_teb reports.
    pub teb: AtomicU64,
    /// The monotonic clock, advanced by sleep and wait.
    pub now: AtomicU64,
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
        self.console.load(Ordering::Relaxed)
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

    fn run_guest(&self, _: GuestEntry, _: &'static dyn GuestHandler) -> ! {
        panic!("run_guest")
    }

    fn spawn_guest(&self, entry: GuestEntry) -> platform::Result<()> {
        self.spawned.borrow_mut().push(entry);
        Ok(())
    }

    fn current_teb(&self) -> u64 {
        self.teb.load(Ordering::Relaxed)
    }

    /// Nothing else runs, so a wait that would block times out at once, moving the
    /// clock to its end.
    fn wait(&self, word: &AtomicU32, expected: u32, timeout_ns: Option<u64>) -> bool {
        if word.load(Ordering::Relaxed) != expected {
            return true;
        }
        let ns = timeout_ns.expect("a wait without a timeout would never end");
        self.now.fetch_add(ns, Ordering::Relaxed);
        false
    }

    fn wake(&self, _: &AtomicU32, _: u32) {}

    fn monotonic_ns(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }

    fn sleep(&self, ns: u64) {
        self.now.fetch_add(ns, Ordering::Relaxed);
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
    /// Set when the call ended the calling thread.
    pub ended: bool,
}

impl SyscallFrame for Call {
    fn context(&self) -> GuestContext {
        self.regs
    }

    fn set_context(&mut self, context: &GuestContext) {
        self.resumed = Some(*context);
    }

    fn end_thread(&mut self) {
        self.ended = true;
    }

    fn number(&self) -> u32 {
        self.number
    }

    fn arg(&self, index: usize) -> u64 {
        self.args.get(index).copied().unwrap_or(0)
    }
}
