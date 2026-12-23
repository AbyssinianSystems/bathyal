# ADR-022: Blocked Waits Queue on Their Objects

Status: Approved
Date: 2026-12-23
Owners: Rihoj
Approvers: Rihoj

## Context

ADR-009 blocked every wait on one process-wide generation word, so each signal woke every waiting thread to recheck its objects under the process lock (#67). It also lost signals: two `SetEvent` calls on an auto-reset event, made before a woken thread ran, released one waiter instead of two, because the event only holds one signal.

`ntsync` is still in neither WSL2's kernel nor the CI runner (#7).

## Decision

Waits still use futexes, one per blocked wait. NT state still sits behind one lock.

- A wait that cannot be satisfied at once joins a queue on each of its objects, with a futex word of its own.
- The thread that signals an object satisfies the queued waits it allows, oldest first, under the lock. It takes the objects for each waiter, stores the wait's status and wakes that thread only. Wait-all takes every object at once or stays queued.
- A thread that ends signals its own thread object and each mutant it still owned.
- A wait that times out leaves its queues under the lock, unless a signal satisfied it first; then it reports the signal.
- Byte-range lock requests are not object waits. They keep one shared word, now bumped only by unlocks and closes.

## Consequences

- A signal costs one wake per wait it satisfies, however many threads are blocked elsewhere.
- Each signal releases a waiter at the moment it is made, so none is lost.
- A released mutant goes straight to its oldest waiter. The releasing thread cannot take it back first, so a contended mutex switches threads on most releases.
- An `ntsync` backend (#7) must keep the same rules: signals satisfy waits when made, and wait-all is all or nothing.

## Alternatives Considered

- One futex word per object: waiters would still race for the object after waking, back-to-back sets would still be lost, and a wait on several objects would need `futex_waitv`.
- Waking the right number of waiters without taking the objects for them: a woken waiter can lose the object to a newcomer or time out, and the signal must then be passed on.

## Related

- Supersedes ADR-009
- #67, #7, #32
- `nt/src/waits.rs`, `tests/programs/waiters.c`, `docs/syscalls.md` (Threads)
