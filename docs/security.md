# Security model

Read this before running a program you do not trust.

## Today: no isolation

Bathyal runs guest code natively, in the Bathyal process, with the Linux user's full rights. Nothing inside the process separates guest from host:

- Guest code can read and write any host memory, including Bathyal's own state and the thread-local Syscall User Dispatch selector (`platform-linux/src/lib.rs`). Setting that byte to ALLOW lets the guest make raw Linux system calls.
- Guest code can call host code (glibc, Bathyal) directly.
- Drive C: is the working directory (ADR-015). Its containment (`docs/adr/ADR-017-drive-c-resolved-in-root.md`) keeps well-behaved programs inside it; it does not stop a hostile one, which can make Linux calls itself.

So a Windows program run under Bathyal can do anything the Linux user can: read and change their files, use the network, start processes. Treat running a `.exe` under Bathyal exactly like running a Linux binary from the same source.

## What the in-process checks are for

Bathyal still validates what guests pass it, because real programs pass bad pointers and odd sizes by mistake and Windows answers those with an error, not a crash:

- Guest pointers go through `Platform::read_guest`/`write_guest` (ADR-018), so a bad one returns `STATUS_ACCESS_VIOLATION` instead of ending the process.
- Virtual memory calls reject ranges that wrap or run backwards before any host call.
- Regions Bathyal allocates for a thread (stack, TEB) are released only while that thread still owns them.
- Host log lines escape control characters taken from guests or PE files, so they cannot drive the terminal.

These are robustness and compatibility measures. None of them is a security boundary.

## M9: the sandbox

Isolation arrives in M9 (`docs/milestones.md`), and it must be enforced outside the guest's reach:

- Process-level confinement: seccomp filters and Landlock rulesets applied to the whole Bathyal process before guest code starts, or a separate, unprivileged host process for the guest.
- No security decision may rest on state the guest can write: Bathyal's heap, the selector byte, the TEB, or any check made inside the process.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
