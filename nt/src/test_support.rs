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

use platform::{DirEntry, Error, ErrorKind, FileInfo, FileTarget, FileTimes, HostFile, GuestContext, GuestEntry, Platform, Protection, StdStream, SyscallFrame, GuestHandler};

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
    /// A case-sensitive in-memory file system: host path to node. The working
    /// directory is the empty path and always exists.
    pub fs: Mutex<std::collections::BTreeMap<String, Node>>,
    /// Read-only state and times set on a path, if any were.
    pub meta: Mutex<std::collections::BTreeMap<String, (bool, FileTimes)>>,
    /// File numbers, given to a path when it is first opened.
    pub ids: Mutex<std::collections::BTreeMap<String, u64>>,
    /// Open files: index is the HostFile number, value its path.
    pub open: Record<Option<String>>,
    /// What standard input will read.
    pub stdin: Record<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Dir,
    File(Vec<u8>),
}

fn fail<T>(kind: ErrorKind) -> platform::Result<T> {
    Err(Error::new(kind, 0))
}

/// "a/./b" and "./a" to "a/b" and "a"; "." to "".
fn normalize(path: &str) -> String {
    path.split('/').filter(|p| !p.is_empty() && *p != ".").collect::<Vec<_>>().join("/")
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(p, _)| p)
}

impl MockPlatform {
    fn node(&self, path: &str) -> platform::Result<Node> {
        let path = normalize(path);
        if path.is_empty() {
            return Ok(Node::Dir);
        }
        let fs = self.fs.lock().unwrap();
        // A file where a directory is expected, as Linux reports it.
        let mut prefix = String::new();
        for part in path.split('/').collect::<Vec<_>>().split_last().unwrap().1 {
            prefix = if prefix.is_empty() { String::from(*part) } else { alloc::format!("{prefix}/{part}") };
            match fs.get(&prefix) {
                Some(Node::Dir) => {}
                Some(Node::File(_)) => return fail(ErrorKind::NotADirectory),
                None => return fail(ErrorKind::NotFound),
            }
        }
        fs.get(&path).cloned().ok_or(Error::new(ErrorKind::NotFound, 0))
    }

    /// Fail unless the parent directory of `path` exists.
    fn parent_exists(&self, path: &str) -> platform::Result<()> {
        match self.node(parent(&normalize(path)))? {
            Node::Dir => Ok(()),
            Node::File(_) => fail(ErrorKind::NotADirectory),
        }
    }

    fn path_of(&self, file: HostFile) -> String {
        self.open.borrow()[file.0 as usize].clone().expect("an open file")
    }

    fn target_path(&self, target: FileTarget<'_>) -> String {
        match target {
            FileTarget::Open(file) => self.path_of(file),
            FileTarget::Directory(path) => normalize(path),
        }
    }

    pub fn add(&self, path: &str, node: Node) {
        self.fs.lock().unwrap().insert(String::from(path), node);
    }

    pub fn contents(&self, path: &str) -> Option<Node> {
        self.fs.lock().unwrap().get(path).cloned()
    }
}

/// The mock treats guest addresses below this as unmapped.
pub const BAD_POINTER_LIMIT: u64 = 0x10000;

impl Platform for MockPlatform {
    fn page_size(&self) -> usize {
        PAGE
    }

    fn map(&self, at: Option<usize>, len: usize, _prot: Protection) -> platform::Result<*mut u8> {
        if at.is_some() {
            // Every preferred base is "taken", so every load relocates.
            return Err(Error::new(ErrorKind::AlreadyExists, 17));
        }
        let layout = std::alloc::Layout::from_size_align(len, 0x10000).unwrap();
        // SAFETY: non-zero size. Leaked: tests are short-lived.
        let p = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!p.is_null());
        Ok(p)
    }

    fn map_below(&self, _limit: usize, len: usize, prot: Protection) -> platform::Result<*mut u8> {
        // Host heap addresses: tests do not run 32-bit code.
        self.map(None, len, prot)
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

    /// Addresses below 64K (where Windows maps nothing) stand for bad pointers.
    fn read_guest(&self, addr: u64, buf: &mut [u8]) -> platform::Result<()> {
        if addr < BAD_POINTER_LIMIT {
            return Err(Error::new(ErrorKind::Other, 14));
        }
        // SAFETY: tests pass memory they own.
        unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, buf.as_mut_ptr(), buf.len()) };
        Ok(())
    }

    fn write_guest(&self, addr: u64, bytes: &[u8]) -> platform::Result<()> {
        if addr < BAD_POINTER_LIMIT {
            return Err(Error::new(ErrorKind::Other, 14));
        }
        // SAFETY: tests pass memory they own.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len()) };
        Ok(())
    }

    fn std_kind(&self, _: StdStream) -> platform::StreamKind {
        if self.console.load(Ordering::Relaxed) { platform::StreamKind::Console } else { platform::StreamKind::Pipe }
    }

    fn console_size(&self) -> Option<(u16, u16)> {
        None
    }

    /// Standard input holds whatever `stdin` holds, consumed as it is read.
    fn read_std(&self, _: StdStream, buf: &mut [u8]) -> platform::Result<usize> {
        let mut input = self.stdin.borrow_mut();
        let n = buf.len().min(input.len());
        buf[..n].copy_from_slice(&input[..n]);
        input.drain(..n);
        Ok(n)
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

    /// The Unix epoch plus the monotonic clock.
    fn realtime_ns(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }

    fn cpu_times(&self) -> platform::CpuTimes {
        platform::CpuTimes { user_ns: 2_000_000_000, kernel_ns: 30_000 }
    }

    fn processor_count(&self) -> u32 {
        4
    }

    fn flush_file(&self, _: HostFile) -> platform::Result<()> {
        Ok(())
    }

    fn open_file(&self, path: &str, _write: bool, create_new: bool, truncate: bool) -> platform::Result<HostFile> {
        let path = normalize(path);
        match self.node(&path) {
            Ok(Node::Dir) => return fail(if create_new { ErrorKind::AlreadyExists } else { ErrorKind::IsADirectory }),
            Ok(Node::File(_)) if create_new => return fail(ErrorKind::AlreadyExists),
            Ok(Node::File(_)) => {
                if truncate {
                    self.add(&path, Node::File(Vec::new()));
                }
            }
            Err(e) if e.kind == ErrorKind::NotFound && create_new => {
                self.parent_exists(&path)?;
                self.add(&path, Node::File(Vec::new()));
            }
            Err(e) => return Err(e),
        }
        let mut open = self.open.borrow_mut();
        let file = HostFile(open.len() as u64);
        self.ids.lock().unwrap().entry(path.clone()).or_insert(file.0 + 1);
        open.push(Some(path));
        Ok(file)
    }

    fn close_file(&self, file: HostFile) {
        self.open.borrow_mut()[file.0 as usize] = None;
    }

    fn read_at(&self, file: HostFile, offset: u64, buf: &mut [u8]) -> platform::Result<usize> {
        let Some(Node::File(data)) = self.contents(&self.path_of(file)) else { return fail(ErrorKind::Other) };
        let start = (offset as usize).min(data.len());
        let n = buf.len().min(data.len() - start);
        buf[..n].copy_from_slice(&data[start..start + n]);
        Ok(n)
    }

    fn write_at(&self, file: HostFile, offset: u64, buf: &[u8]) -> platform::Result<usize> {
        let path = self.path_of(file);
        let Some(Node::File(mut data)) = self.contents(&path) else { return fail(ErrorKind::Other) };
        let end = offset as usize + buf.len();
        if data.len() < end {
            data.resize(end, 0);
        }
        data[offset as usize..end].copy_from_slice(buf);
        self.add(&path, Node::File(data));
        Ok(buf.len())
    }

    fn file_size(&self, file: HostFile) -> platform::Result<u64> {
        match self.contents(&self.path_of(file)) {
            Some(Node::File(data)) => Ok(data.len() as u64),
            _ => fail(ErrorKind::Other),
        }
    }

    fn set_file_size(&self, file: HostFile, size: u64) -> platform::Result<()> {
        let path = self.path_of(file);
        let Some(Node::File(mut data)) = self.contents(&path) else { return fail(ErrorKind::Other) };
        data.resize(size as usize, 0);
        self.add(&path, Node::File(data));
        Ok(())
    }

    fn set_file_times(&self, target: FileTarget<'_>, accessed: Option<i64>, modified: Option<i64>) -> platform::Result<()> {
        let path = self.target_path(target);
        let mut meta = self.meta.lock().unwrap();
        let times = &mut meta.entry(path).or_default().1;
        times.accessed = accessed.unwrap_or(times.accessed);
        times.modified = modified.unwrap_or(times.modified);
        Ok(())
    }

    fn set_read_only(&self, target: FileTarget<'_>, read_only: bool) -> platform::Result<()> {
        self.meta.lock().unwrap().entry(self.target_path(target)).or_default().0 = read_only;
        Ok(())
    }

    fn handle_info(&self, file: HostFile) -> platform::Result<FileInfo> {
        self.file_info(&self.path_of(file))
    }

    fn file_info(&self, path: &str) -> platform::Result<FileInfo> {
        let (read_only, times) = self.meta.lock().unwrap().get(&normalize(path)).copied().unwrap_or_default();
        let id = self.ids.lock().unwrap().get(&normalize(path)).copied().unwrap_or_default();
        Ok(match self.node(path)? {
            Node::Dir => FileInfo { directory: true, read_only, times, ..FileInfo::default() },
            Node::File(data) => FileInfo { directory: false, id, read_only, size: data.len() as u64, times, ..FileInfo::default() },
        })
    }

    fn read_dir(&self, path: &str) -> platform::Result<Vec<DirEntry>> {
        let dir = normalize(path);
        if self.node(&dir)? != Node::Dir {
            return fail(ErrorKind::NotADirectory);
        }
        let paths: Vec<String> = self.fs.lock().unwrap().keys().filter(|p| parent(p) == dir && !p.is_empty()).cloned().collect();
        paths.iter().map(|p| Ok(DirEntry { name: String::from(p.rsplit('/').next().unwrap()), info: self.file_info(p)? })).collect()
    }

    fn create_dir(&self, path: &str) -> platform::Result<()> {
        let path = normalize(path);
        if self.node(&path).is_ok() {
            return fail(ErrorKind::AlreadyExists);
        }
        self.parent_exists(&path)?;
        self.add(&path, Node::Dir);
        Ok(())
    }

    fn remove_file(&self, path: &str) -> platform::Result<()> {
        let path = normalize(path);
        match self.node(&path)? {
            Node::Dir => fail(ErrorKind::IsADirectory),
            Node::File(_) => {
                self.ids.lock().unwrap().remove(&path);
                self.fs.lock().unwrap().remove(&path);
                Ok(())
            }
        }
    }

    fn remove_dir(&self, path: &str) -> platform::Result<()> {
        let path = normalize(path);
        if self.node(&path)? != Node::Dir {
            return fail(ErrorKind::NotADirectory);
        }
        if !self.read_dir(&path)?.is_empty() {
            return fail(ErrorKind::DirectoryNotEmpty);
        }
        self.fs.lock().unwrap().remove(&path);
        Ok(())
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> platform::Result<()> {
        let (from, to) = (normalize(from), normalize(to));
        let node = self.node(&from)?;
        self.parent_exists(&to)?;
        if !replace && self.node(&to).is_ok() {
            return fail(ErrorKind::AlreadyExists);
        }
        let mut ids = self.ids.lock().unwrap();
        ids.remove(&to);
        if let Some(id) = ids.remove(&from) {
            ids.insert(to.clone(), id);
        }
        for open in self.open.borrow_mut().iter_mut().flatten().filter(|p| **p == from) {
            open.clone_from(&to);
        }
        let mut fs = self.fs.lock().unwrap();
        fs.remove(&from);
        fs.insert(to, node);
        Ok(())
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
