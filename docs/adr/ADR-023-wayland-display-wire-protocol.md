# ADR-023: Windows on Screen Through a Hand-Written Wayland Client

Status: Approved
Date: 2026-12-23
Owners: Rihoj
Approvers: Rihoj

## Context

M5 is done when a test window with a button opens and responds to clicks. `tests/programs/window_visible.c` passes in CI since PR #87, but guest user32 paints into memory only: nothing reaches a screen. ADR-016 keeps window state in guest user32 and gives the host "a narrow display and input channel behind the platform trait (Wayland on Linux, with a headless backend for tests that never show a window)". This record fixes that channel.

A Wayland client can come from the `wayland-client` crates, from the system `libwayland-client` over FFI, or be written here. Bathyal needs a small part of the protocol: shared-memory buffers, one toplevel role and pointer input.

## Decision

- **Guest side.** Guest user32 composes each shown top-level window (its own surface, then its visible children at their offsets) and hands the host finished 32-bit pixels. The host never sees HWNDs, messages or GDI objects.
- **Guest to host.** Four Bathyal-private NT calls, exported by guest ntdll: `BathyalWindowShow(width, height)` returns a host window id, `BathyalWindowPresent(id, pixels, width, height, stride)` copies pixels to it, `BathyalWindowDestroy(id)` removes it, and `BathyalInputPoll(event)` returns the next pointer event (window id, position in that window, button state) or `STATUS_NO_MORE_ENTRIES`. Arguments are plain values and one structure of 32-bit fields, so the i686 thunk only widens values.
- **Platform trait.** `Platform` gains the same four operations. A backend with no display accepts and discards windows and reports no input.
- **Linux backend.** `platform-linux` speaks the Wayland wire protocol itself, written from the protocol specifications (`wayland.xml`, `xdg-shell.xml`): `wl_display`, `wl_registry`, `wl_callback`, `wl_compositor`, `wl_surface`, `wl_shm`, `wl_shm_pool`, `wl_buffer`, `wl_seat`, `wl_pointer`, `xdg_wm_base`, `xdg_surface` and `xdg_toplevel`, over the Unix socket in `XDG_RUNTIME_DIR/WAYLAND_DISPLAY`, with buffers in a `memfd` passed by `SCM_RIGHTS`. No Wayland crate and no `libwayland`. It connects only when `WAYLAND_DISPLAY` is set; otherwise windows are discarded, as in CI.
- **Input.** Guest user32 polls host input whenever it looks for a message, and `GetMessageW` wakes every 10 ms while a host window exists. A pointer move sets the cursor to the window's position plus the surface-local point; a button goes through the same hit test and input queue as `SendInput`.
- **Placement.** Wayland does not let clients place toplevels. Bathyal keeps the program's own window coordinates for hit testing and `ClientToScreen`; the compositor puts the surface where it likes.
- **Tests.** The Windows oracle stays as it is (ADR-016). The Wayland client is tested by Bathyal-only Rust tests in `platform-linux` against a scripted compositor on a socket pair: they check the requests Bathyal sends and feed it configure and pointer events. A run under WSLg confirms a real compositor shows the window.

## Consequences

- No new dependency, nothing to audit in `THIRD-PARTY.md`, and no C library at run time.
- Bathyal owns the protocol code: unknown events must be skipped by size, and the compositor's `ping`, `configure` and `wl_buffer.release` must be handled or the window freezes.
- Only what the M5 tests need exists: no keyboard, no cursor images, no decorations, no resizing, no fractional scale or multiple outputs. Each later need adds requests here.
- Diff runs under WSLg open a real window for `window_visible`, and the developer's own pointer can reach it, as on Windows.
- The kernel track needs its own display backend behind the same four operations.

## Alternatives Considered

- `wayland-client` and `wayland-protocols` crates (MIT, pure Rust backend): least code, but a dependency tree for a few requests. Not chosen (Rihoj, 2026-12-23).
- System `libwayland-client` over FFI: the reference implementation, but a run-time C dependency that CI and WSL must match.
- Moving window composition to the host: lets the host repaint without the guest, but splits window state across the boundary ADR-016 drew.

## Related

- ADR-016 (window state in guest user32), ADR-002 (platform trait), ADR-010 and ADR-011 (WoW64 calls)
- `tests/programs/window_visible.c`, `guest/user32`, `platform-linux`
- Wayland protocol specifications: https://gitlab.freedesktop.org/wayland/wayland/-/blob/main/protocol/wayland.xml, https://gitlab.freedesktop.org/wayland/wayland-protocols/-/blob/main/stable/xdg-shell/xdg-shell.xml
