// SPDX-License-Identifier: GPL-3.0-or-later
//! Waitable objects: events, mutants (mutexes), semaphores, and threads, and what it
//! takes to satisfy a wait on them.
//!
//! State changes only under the process lock (see `syscalls`), so a wait checks and
//! acquires all its objects at once; the atomics are only for shared ownership.
//! After any change that could satisfy a wait, the caller signals the object, which
//! satisfies the waits queued on it (see `waits`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering::Relaxed};

use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_ABANDONED_WAIT_0, STATUS_WAIT_0};

use crate::handles::Object;

pub struct Event {
    /// Manual reset (a notification event) stays signaled until reset; otherwise one
    /// satisfied wait resets it.
    pub manual: bool,
    pub signaled: AtomicBool,
}

pub struct Semaphore {
    pub count: AtomicI32,
    pub maximum: i32,
}

pub struct Mutant {
    /// Owning thread id, or 0.
    pub owner: AtomicU64,
    pub recursion: AtomicU32,
}

impl Event {
    pub fn new(manual: bool, signaled: bool) -> Arc<Self> {
        Arc::new(Self { manual, signaled: AtomicBool::new(signaled) })
    }
}

/// Whether a wait by thread `me` on `object` could be satisfied now. `alive` tells
/// whether a thread id still runs: a mutant whose owner has ended is abandoned and
/// free.
pub fn ready(object: &Object, me: u64, alive: &dyn Fn(u64) -> bool) -> bool {
    match object {
        Object::Event(e) => e.signaled.load(Relaxed),
        Object::Semaphore(s) => s.count.load(Relaxed) > 0,
        Object::Mutant(m) => {
            let owner = m.owner.load(Relaxed);
            owner == 0 || owner == me || !alive(owner)
        }
        Object::Thread(t) => t.has_ended(),
        Object::Std(_) | Object::File(_) | Object::Directory(_) => false,
    }
}

/// Take a ready object for thread `me`. Returns whether it was an abandoned mutant.
fn acquire(object: &Object, me: u64) -> bool {
    match object {
        Object::Event(e) => {
            if !e.manual {
                e.signaled.store(false, Relaxed);
            }
            false
        }
        Object::Semaphore(s) => {
            s.count.fetch_sub(1, Relaxed);
            false
        }
        Object::Mutant(m) => {
            let owner = m.owner.load(Relaxed);
            if owner == me {
                m.recursion.fetch_add(1, Relaxed);
                return false;
            }
            m.owner.store(me, Relaxed);
            m.recursion.store(1, Relaxed);
            owner != 0
        }
        _ => false,
    }
}

/// Try to satisfy a wait for any (`all` false) or all of `objects`. Returns the wait
/// status if it is satisfied, with the objects acquired; `None` leaves them alone.
pub fn try_wait(objects: &[Object], all: bool, me: u64, alive: &dyn Fn(u64) -> bool) -> Option<NTSTATUS> {
    if all {
        if !objects.iter().all(|o| ready(o, me, alive)) {
            return None;
        }
        let mut abandoned = false;
        for o in objects {
            abandoned |= acquire(o, me);
        }
        return Some(if abandoned { STATUS_ABANDONED_WAIT_0 } else { STATUS_WAIT_0 });
    }
    let index = objects.iter().position(|o| ready(o, me, alive))?;
    let base = if acquire(&objects[index], me) { STATUS_ABANDONED_WAIT_0 } else { STATUS_WAIT_0 };
    Some(base + index as NTSTATUS)
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering::Relaxed};

    use windows_sys::Win32::Foundation::{STATUS_ABANDONED_WAIT_0, STATUS_WAIT_0};

    use super::{try_wait, Event, Mutant, Semaphore};
    use crate::handles::Object;

    const ME: u64 = 0x104;
    const OTHER: u64 = 0x108;

    fn alive(id: u64) -> bool {
        id == ME || id == OTHER
    }

    fn semaphore(count: i32) -> Arc<Semaphore> {
        Arc::new(Semaphore { count: AtomicI32::new(count), maximum: 10 })
    }

    fn mutant(owner: u64) -> Arc<Mutant> {
        Arc::new(Mutant { owner: AtomicU64::new(owner), recursion: AtomicU32::new(u32::from(owner != 0)) })
    }

    #[test]
    fn wait_any_takes_the_lowest_ready_object_only() {
        let (a, b) = (Event::new(false, true), Event::new(false, true));
        let objects = [Object::Event(a.clone()), Object::Event(b.clone())];
        assert_eq!(try_wait(&objects, false, ME, &alive), Some(STATUS_WAIT_0));
        assert!(!a.signaled.load(Relaxed) && b.signaled.load(Relaxed));
        assert_eq!(try_wait(&objects, false, ME, &alive), Some(STATUS_WAIT_0 + 1));
        assert_eq!(try_wait(&objects, false, ME, &alive), None);
    }

    #[test]
    fn wait_all_takes_nothing_until_everything_is_ready() {
        let (s, e) = (semaphore(1), Event::new(true, false));
        let objects = [Object::Semaphore(s.clone()), Object::Event(e.clone())];
        assert_eq!(try_wait(&objects, true, ME, &alive), None);
        assert_eq!(s.count.load(Relaxed), 1);
        e.signaled.store(true, Relaxed);
        assert_eq!(try_wait(&objects, true, ME, &alive), Some(STATUS_WAIT_0));
        assert_eq!(s.count.load(Relaxed), 0);
        assert!(e.signaled.load(Relaxed), "a manual event stays signaled");
    }

    #[test]
    fn mutants_are_recursive_for_their_owner_and_abandoned_when_it_ends() {
        let m = mutant(OTHER);
        let objects = [Object::Mutant(m.clone())];
        assert_eq!(try_wait(&objects, false, ME, &alive), None);
        assert_eq!(try_wait(&objects, false, OTHER, &alive), Some(STATUS_WAIT_0));
        assert_eq!(m.recursion.load(Relaxed), 2);
        let ended = |id: u64| id == ME;
        assert_eq!(try_wait(&objects, false, ME, &ended), Some(STATUS_ABANDONED_WAIT_0));
        assert_eq!((m.owner.load(Relaxed), m.recursion.load(Relaxed)), (ME, 1));
        assert_eq!(try_wait(&objects, false, ME, &ended), Some(STATUS_WAIT_0), "abandonment is reported once");
    }
}
