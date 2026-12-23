// SPDX-License-Identifier: GPL-3.0-or-later
//! Blocked waits, queued on the objects they wait for (ADR-022).
//!
//! A wait that cannot be satisfied at once becomes a [`Waiter`], in the queue of each
//! of its objects. Whoever signals an object satisfies the waits that can proceed,
//! oldest first, taking the objects on their behalf, and wakes only those threads. All
//! of it happens under the process lock; a satisfied thread returns without taking it.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use windows_sys::Win32::Foundation::NTSTATUS;

use crate::handles::Object;
use crate::objects;

pub struct Waiter {
    /// The waiting thread's id.
    thread: u64,
    objects: Vec<Object>,
    all: bool,
    /// The wait's result, valid once `done` is 1.
    status: AtomicI32,
    /// 0 while the wait is pending, then 1. The thread blocks on it.
    pub done: AtomicU32,
}

impl Waiter {
    /// The wait's result once it has been satisfied.
    pub fn status(&self) -> Option<NTSTATUS> {
        (self.done.load(Ordering::Acquire) != 0).then(|| self.status.load(Ordering::Relaxed))
    }
}

/// Pending waits by object address, oldest first. A waiter's references keep its
/// objects alive, so an address in use as a key is never reused.
#[derive(Default)]
pub struct WaitQueues(BTreeMap<usize, Vec<Arc<Waiter>>>);

impl WaitQueues {
    /// Queue a wait that `objects::try_wait` could not satisfy.
    pub fn add(&mut self, objects: Vec<Object>, all: bool, thread: u64) -> Arc<Waiter> {
        let waiter = Arc::new(Waiter { thread, objects, all, status: AtomicI32::new(0), done: AtomicU32::new(0) });
        for object in &waiter.objects {
            self.0.entry(object.address()).or_default().push(waiter.clone());
        }
        waiter
    }

    /// Drop a wait from every queue: it timed out or was satisfied.
    pub fn remove(&mut self, waiter: &Arc<Waiter>) {
        for object in &waiter.objects {
            if let Some(queue) = self.0.get_mut(&object.address()) {
                queue.retain(|w| !Arc::ptr_eq(w, waiter));
                if queue.is_empty() {
                    self.0.remove(&object.address());
                }
            }
        }
    }

    /// Satisfy the waits that `object`, just signaled, allows. Returns them, no longer
    /// queued; the caller wakes their threads.
    pub fn satisfy(&mut self, object: &Object, alive: &dyn Fn(u64) -> bool) -> Vec<Arc<Waiter>> {
        let mut satisfied = Vec::new();
        for waiter in self.0.get(&object.address()).into_iter().flatten() {
            // Taken by an earlier waiter: nothing is left for the rest.
            if !objects::ready(object, waiter.thread, alive) {
                break;
            }
            // A wait-all that names the object twice is queued twice.
            if waiter.status().is_some() {
                continue;
            }
            if let Some(status) = objects::try_wait(&waiter.objects, waiter.all, waiter.thread, alive) {
                waiter.status.store(status, Ordering::Relaxed);
                waiter.done.store(1, Ordering::Release);
                satisfied.push(waiter.clone());
            }
        }
        for waiter in &satisfied {
            self.remove(waiter);
        }
        satisfied
    }

    /// The mutants thread `owner` holds that some thread waits for.
    pub fn mutants_of(&self, owner: u64) -> Vec<Object> {
        let queued = self.0.iter().filter_map(|(&address, queue)| queue[0].objects.iter().find(|o| o.address() == address));
        queued.filter(|o| matches!(o, Object::Mutant(m) if m.owner.load(Ordering::Relaxed) == owner)).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering::Relaxed};

    use windows_sys::Win32::Foundation::{STATUS_ABANDONED_WAIT_0, STATUS_WAIT_0};

    use super::{WaitQueues, Waiter};
    use crate::handles::Object;
    use crate::objects::{Event, Mutant, Semaphore};

    fn everyone(_: u64) -> bool {
        true
    }

    fn threads(waiters: &[Arc<Waiter>]) -> Vec<u64> {
        waiters.iter().map(|w| w.thread).collect()
    }

    #[test]
    fn each_set_of_an_auto_event_releases_the_oldest_waiter() {
        let (event, other) = (Event::new(false, false), Event::new(false, false));
        let object = Object::Event(event.clone());
        let mut queues = WaitQueues::default();
        for thread in 1..=3 {
            queues.add(vec![object.clone()], false, thread);
        }
        queues.add(vec![Object::Event(other)], false, 4);
        for thread in 1..=3 {
            event.signaled.store(true, Relaxed);
            let satisfied = queues.satisfy(&object, &everyone);
            assert_eq!(threads(&satisfied), [thread]);
            assert_eq!(satisfied[0].status(), Some(STATUS_WAIT_0));
            assert!(!event.signaled.load(Relaxed), "the wait reset it");
        }
        event.signaled.store(true, Relaxed);
        assert!(queues.satisfy(&object, &everyone).is_empty());
        assert!(event.signaled.load(Relaxed), "nobody waits: it stays signaled");
        assert_eq!(queues.0.len(), 1, "only the other event still has a waiter");
    }

    #[test]
    fn a_manual_event_releases_all_and_a_semaphore_as_many_as_its_count() {
        let event = Object::Event(Event::new(true, true));
        let semaphore = Arc::new(Semaphore { count: AtomicI32::new(2), maximum: 5 });
        let counted = Object::Semaphore(semaphore.clone());
        let mut queues = WaitQueues::default();
        for thread in 1..=3 {
            queues.add(vec![event.clone()], false, thread);
            queues.add(vec![counted.clone()], false, 10 + thread);
        }
        assert_eq!(threads(&queues.satisfy(&event, &everyone)), [1, 2, 3]);
        assert_eq!(threads(&queues.satisfy(&counted, &everyone)), [11, 12]);
        assert_eq!(semaphore.count.load(Relaxed), 0);
    }

    #[test]
    fn a_wait_all_that_cannot_proceed_is_passed_over() {
        let (a, b) = (Event::new(false, true), Event::new(true, false));
        let objects = [Object::Event(a.clone()), Object::Event(b.clone())];
        let mut queues = WaitQueues::default();
        queues.add(objects.to_vec(), true, 1);
        queues.add(objects.to_vec(), false, 2);
        assert_eq!(threads(&queues.satisfy(&objects[0], &everyone)), [2]);
        b.signaled.store(true, Relaxed);
        assert!(queues.satisfy(&objects[1], &everyone).is_empty(), "a was taken");
        a.signaled.store(true, Relaxed);
        assert_eq!(threads(&queues.satisfy(&objects[0], &everyone)), [1]);
        assert!(queues.0.is_empty());
    }

    #[test]
    fn a_removed_wait_takes_nothing() {
        let event = Event::new(false, false);
        let object = Object::Event(event.clone());
        let mut queues = WaitQueues::default();
        let waiter = queues.add(vec![object.clone()], false, 1);
        queues.remove(&waiter);
        event.signaled.store(true, Relaxed);
        assert!(queues.satisfy(&object, &everyone).is_empty());
        assert!(event.signaled.load(Relaxed) && waiter.status().is_none());
    }

    #[test]
    fn one_waiter_takes_an_ended_threads_mutant() {
        let mutant = |owner| Object::Mutant(Arc::new(Mutant { owner: AtomicU64::new(owner), recursion: AtomicU32::new(1) }));
        let (ended, held) = (mutant(9), mutant(8));
        let mut queues = WaitQueues::default();
        for thread in 1..=2 {
            queues.add(vec![held.clone(), ended.clone()], false, thread);
        }
        let mutants = queues.mutants_of(9);
        assert_eq!(mutants.len(), 1);
        let satisfied = queues.satisfy(&mutants[0], &|id| id != 9);
        assert_eq!(threads(&satisfied), [1]);
        assert_eq!(satisfied[0].status(), Some(STATUS_ABANDONED_WAIT_0 + 1));
        assert!(queues.mutants_of(9).is_empty());
    }
}
