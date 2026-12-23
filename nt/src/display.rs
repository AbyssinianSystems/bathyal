// SPDX-License-Identifier: GPL-3.0-or-later
//! The Bathyal-private display calls (ADR-023): guest user32 shows composed window
//! pixels and polls pointer input through them. They pass straight to the platform
//! and take no process lock.

use core::ptr;

use platform::{Platform, SyscallFrame};
use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_DATATYPE_MISALIGNMENT, STATUS_INVALID_PARAMETER, STATUS_NO_MORE_ENTRIES, STATUS_SUCCESS};

use crate::abi::InputEvent;
use crate::syscalls::Shared;

/// The largest window side Bathyal accepts, in pixels.
const MAX_SIDE: u64 = 16384;

impl<P: Platform> Shared<P> {
    /// BathyalWindowShow(width, height, *Id)
    pub(crate) fn window_show(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (width, height, out) = (f.arg(0), f.arg(1), f.arg(2));
        if width > MAX_SIDE || height > MAX_SIDE || out == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let id = self.platform().window_show(width as u32, height as u32);
        // SAFETY: guest pointer; see the syscalls module note on validation.
        unsafe { ptr::write_unaligned(out as *mut u32, id) };
        STATUS_SUCCESS
    }

    /// BathyalWindowPresent(id, pixels, width, height, stride)
    pub(crate) fn window_present(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (id, pixels, width, height, stride) = (f.arg(0) as u32, f.arg(1), f.arg(2), f.arg(3), f.arg(4));
        if width > MAX_SIDE || height > MAX_SIDE || stride < width || stride > MAX_SIDE || pixels == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if pixels % 4 != 0 {
            return STATUS_DATATYPE_MISALIGNMENT;
        }
        let len = (stride * height.saturating_sub(1) + width) as usize;
        // SAFETY: an aligned guest pointer to `len` pixels; see the syscalls module
        // note on validation.
        let pixels = unsafe { core::slice::from_raw_parts(pixels as *const u32, len) };
        self.platform().window_present(id, pixels, width as u32, height as u32, stride as u32);
        STATUS_SUCCESS
    }

    /// BathyalWindowDestroy(id)
    pub(crate) fn window_destroy(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        self.platform().window_destroy(f.arg(0) as u32);
        STATUS_SUCCESS
    }

    /// BathyalInputPoll(*InputEvent)
    pub(crate) fn input_poll(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let out = f.arg(0);
        if out == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let Some(e) = self.platform().input_poll() else {
            return STATUS_NO_MORE_ENTRIES;
        };
        let event = InputEvent { window: e.window, x: e.x, y: e.y, buttons: e.buttons };
        // SAFETY: guest pointer; see the syscalls module note on validation.
        unsafe { ptr::write_unaligned(out as *mut InputEvent, event) };
        STATUS_SUCCESS
    }
}
