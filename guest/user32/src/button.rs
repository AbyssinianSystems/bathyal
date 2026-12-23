// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! The built-in BUTTON class: push buttons only. A click is a left button press
//! and release inside the button; the release sends the parent WM_COMMAND with
//! BN_CLICKED, while the release is being handled (window_basic capture).
//! BM_CLICK sends the press and release to the button itself.

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::SystemServices::MK_LBUTTON;
use windows_sys::Win32::UI::WindowsAndMessaging::{BM_CLICK, BN_CLICKED, WM_COMMAND, WM_LBUTTONDOWN, WM_LBUTTONUP};

use crate::{send, with_window, DefWindowProcW};

pub unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        BM_CLICK => {
            send(hwnd as usize, WM_LBUTTONDOWN, MK_LBUTTON as WPARAM, 0);
            send(hwnd as usize, WM_LBUTTONUP, 0, 0);
            0
        }
        WM_LBUTTONDOWN => {
            with_window(hwnd, |w| w.pressed = true);
            0
        }
        WM_LBUTTONUP => {
            // Client coordinates, signed 16-bit each.
            let x = lp as u16 as i16 as i32;
            let y = (lp >> 16) as u16 as i16 as i32;
            let click = with_window(hwnd, |w| {
                let was = core::mem::replace(&mut w.pressed, false);
                (was && x >= 0 && y >= 0 && x < w.cx && y < w.cy).then_some((w.parent, w.id))
            });
            if let Some(Some((parent, id))) = click {
                if parent != 0 {
                    send(parent, WM_COMMAND, ((BN_CLICKED as usize) << 16) | (id & 0xFFFF), hwnd as LPARAM);
                }
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
