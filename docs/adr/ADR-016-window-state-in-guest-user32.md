# ADR-016: Window State in Guest user32; Tests Drive Their Own Input

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj

## Context

M5 needs `user32` and `gdi32`: window classes, windows, message queues, a push button, painting and input. On Windows that state lives in the kernel (`win32k`), reached through `NtUser*` and `NtGdi*` system calls. Bathyal could mirror that in `nt/`, but every such call that takes a structure (`MSG`, `CREATESTRUCTW`, `WNDCLASSEXW`) would then need a hand-written WoW64 thunk in the i686 ntdll (ADR-010, ADR-011), and the first M5 test needs no host service at all.

M5 also needs a Windows oracle for clicks. A test that waits for real mouse input cannot be captured unattended, and the desktop under WSL interop is the developer's own.

## Decision

- Window classes, windows (HWND table), per-thread message queues and the built-in control classes live in the guest `user32.dll`, in-process, in original Rust built natively for x86_64 and i686. A message queue waits on an ordinary NT event. `user32` sends creation, destroy and dispatch messages itself; the host never calls back into guest window procedures.
- The host gains only what a window on screen needs, when a test needs it: a narrow display and input channel behind the platform trait (Wayland on Linux, with a headless backend for tests that never show a window).
- Oracle tests drive their own input: they post or send mouse and keyboard messages (`PostMessageW`, `SendMessageW`, `BM_CLICK`) and later call `SendInput`, and they keep their windows hidden unless a test is about showing one. Output stays a stdout and exit-code diff in `scripts/diff-run.sh`. Real Wayland input is covered by a Bathyal-only CI test under a headless compositor, not by the Windows oracle.

## Consequences

- No new system calls and no WoW64 thunks for window management; both bitnesses run the same Rust.
- Windows of different processes cannot see each other (`FindWindow`, cross-process `SendMessage`). Moving the window table to the host for that needs a new ADR.
- Cross-thread `SendMessageW` is not implemented yet; it logs `STATUS_NOT_IMPLEMENTED`.
- The real-input path from the compositor is tested against Bathyal's own expectations, not against a Windows capture.

## Alternatives Considered

- `win32k`-style state in `nt/` behind `NtUser*` calls: closer to Windows and ready for cross-process windows, but costs new system calls and WoW64 thunks for every structure before the first test passes.
- Harness-driven real input on both sides (a Windows helper calling `SendInput`, a compositor injecting pointer events in CI): more faithful, but a large harness before the first pass, and capture would move the developer's own mouse.

## Related

- `tests/programs/window_basic.c`, `guest/user32`
- `docs/milestones.md` (M5), ADR-005, ADR-010, ADR-011
