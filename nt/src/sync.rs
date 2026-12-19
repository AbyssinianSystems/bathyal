// SPDX-License-Identifier: GPL-3.0-or-later
//! A lock built on the platform's wait and wake, for state every guest thread shares.
//!
//! Every user runs inside a guest thread's system call or fault handler, where the
//! host blocks signals, so a thread never re-enters a lock it holds.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

use platform::Platform;

const UNLOCKED: u32 = 0;
const LOCKED: u32 = 1;
/// Locked, and some thread may be waiting.
const CONTENDED: u32 = 2;

pub struct Lock<T> {
    state: AtomicU32,
    value: UnsafeCell<T>,
}

// SAFETY: the value is reached only through a guard, and one guard exists at a time.
unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub const fn new(value: T) -> Self {
        Self { state: AtomicU32::new(UNLOCKED), value: UnsafeCell::new(value) }
    }

    pub fn lock<'a, P: Platform>(&'a self, platform: &'a P) -> Guard<'a, T, P> {
        if self.state.compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed).is_err() {
            while self.state.swap(CONTENDED, Ordering::Acquire) != UNLOCKED {
                platform.wait(&self.state, CONTENDED, None);
            }
        }
        Guard { lock: self, platform }
    }
}

pub struct Guard<'a, T, P: Platform> {
    lock: &'a Lock<T>,
    platform: &'a P,
}

impl<T, P: Platform> Deref for Guard<'_, T, P> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: this guard holds the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T, P: Platform> DerefMut for Guard<'_, T, P> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: this guard holds the lock.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T, P: Platform> Drop for Guard<'_, T, P> {
    fn drop(&mut self) {
        if self.lock.state.swap(UNLOCKED, Ordering::Release) == CONTENDED {
            self.platform.wake(&self.lock.state, 1);
        }
    }
}
