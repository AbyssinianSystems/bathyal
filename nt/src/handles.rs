// SPDX-License-Identifier: GPL-3.0-or-later
//! The process handle table: host standard streams, threads, sync objects, files and
//! directories so far.

use alloc::sync::Arc;
use alloc::vec::Vec;

use platform::StdStream;

use crate::files::{Directory, File};
use crate::objects::{Event, Mutant, Semaphore};
use crate::thread::Thread;

#[derive(Clone)]
pub enum Object {
    Std(StdStream),
    Thread(Arc<Thread>),
    Event(Arc<Event>),
    Mutant(Arc<Mutant>),
    Semaphore(Arc<Semaphore>),
    File(Arc<File>),
    Directory(Arc<Directory>),
}

impl Object {
    /// Where the shared object lives: its identity while any reference to it exists.
    /// 0 for a standard stream.
    pub fn address(&self) -> usize {
        match self {
            Self::Std(_) => 0,
            Self::Thread(o) => Arc::as_ptr(o) as usize,
            Self::Event(o) => Arc::as_ptr(o) as usize,
            Self::Mutant(o) => Arc::as_ptr(o) as usize,
            Self::Semaphore(o) => Arc::as_ptr(o) as usize,
            Self::File(o) => Arc::as_ptr(o) as usize,
            Self::Directory(o) => Arc::as_ptr(o) as usize,
        }
    }
}

/// `NtCurrentProcess()`: the pseudo handle -1.
pub const CURRENT_PROCESS: u64 = u64::MAX;

#[derive(Default)]
pub struct Handles {
    slots: Vec<Option<Object>>,
}

impl Handles {
    /// Insert an object and return its handle. Handle values are multiples of 4, as on
    /// Windows, starting at 4. Freed handle values are reused, lowest first.
    pub fn insert(&mut self, object: Object) -> u64 {
        let index = match self.slots.iter().position(Option::is_none) {
            Some(i) => {
                self.slots[i] = Some(object);
                i
            }
            None => {
                self.slots.push(Some(object));
                self.slots.len() - 1
            }
        };
        (index as u64 + 1) * 4
    }

    pub fn get(&self, handle: u64) -> Option<Object> {
        self.slots.get(Self::index(handle)?).cloned().flatten()
    }

    /// What the open handles refer to.
    pub fn objects(&self) -> impl Iterator<Item = &Object> {
        self.slots.iter().flatten()
    }

    /// Close a handle, returning what it referred to.
    pub fn remove(&mut self, handle: u64) -> Option<Object> {
        let index = Self::index(handle)?;
        self.slots.get_mut(index)?.take()
    }

    fn index(handle: u64) -> Option<usize> {
        if handle == 0 || !handle.is_multiple_of(4) {
            return None;
        }
        usize::try_from(handle / 4 - 1).ok()
    }
}
