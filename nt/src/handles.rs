// SPDX-License-Identifier: GPL-3.0-or-later
//! The process handle table. Milestone 1 knows one kind of object: a host standard
//! stream. M2 grows this into the object manager.

use alloc::vec::Vec;

use platform::StdStream;

#[derive(Clone, Copy, Debug)]
pub enum Object {
    Std(StdStream),
}

/// `NtCurrentProcess()`: the pseudo handle -1.
pub const CURRENT_PROCESS: u64 = u64::MAX;

#[derive(Default)]
pub struct Handles {
    slots: Vec<Option<Object>>,
}

impl Handles {
    /// Insert an object and return its handle. Handle values are multiples of 4, as on
    /// Windows, starting at 4.
    pub fn insert(&mut self, object: Object) -> u64 {
        self.slots.push(Some(object));
        (self.slots.len() as u64) * 4
    }

    pub fn get(&self, handle: u64) -> Option<Object> {
        if handle == 0 || handle % 4 != 0 {
            return None;
        }
        let index = usize::try_from(handle / 4 - 1).ok()?;
        self.slots.get(index).copied().flatten()
    }
}
