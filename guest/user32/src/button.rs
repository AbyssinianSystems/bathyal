// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! The built-in BUTTON class: push buttons only. A click is a left button press
//! and release inside the button; the release sends the parent WM_COMMAND with
//! BN_CLICKED, while the release is being handled (window_basic capture).
//! BM_CLICK sends the press and release to the button itself.
//!
//! Painting is Bathyal's own look, not Windows': a light gray face with a darker
//! one-pixel border, blue while pressed. There is no text yet (no fonts).

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{HGDIOBJ, PAINTSTRUCT};
use windows_sys::Win32::System::SystemServices::MK_LBUTTON;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BM_CLICK, BN_CLICKED, WM_COMMAND, WM_ERASEBKGND, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_PAINT,
};

use crate::{invalidate, send, with_window, BeginPaint, CreateSolidBrush, DefWindowProcW, DeleteObject, EndPaint, FillRect};

/// COLORREF values (0x00BBGGRR) for the face and border, up and pressed.
const FACE: u32 = 0x00E0_E0E0;
const BORDER: u32 = 0x00A0_A0A0;
const FACE_PRESSED: u32 = 0x00F0_D8C0;
const BORDER_PRESSED: u32 = 0x0090_5000;

fn paint(hwnd: HWND) {
    let Some((pressed, cx, cy)) = with_window(hwnd, |w| (w.pressed, w.cx, w.cy)) else {
        return;
    };
    let (face, border) = if pressed { (FACE_PRESSED, BORDER_PRESSED) } else { (FACE, BORDER) };
    let mut ps = PAINTSTRUCT::default();
    // SAFETY: a local PAINTSTRUCT and RECTs; plain gdi32 calls.
    unsafe {
        let dc = BeginPaint(hwnd, &mut ps);
        if !dc.is_null() {
            let border = CreateSolidBrush(border);
            let face = CreateSolidBrush(face);
            FillRect(dc, &RECT { left: 0, top: 0, right: cx, bottom: cy }, border);
            FillRect(dc, &RECT { left: 1, top: 1, right: cx - 1, bottom: cy - 1 }, face);
            DeleteObject(face as HGDIOBJ);
            DeleteObject(border as HGDIOBJ);
        }
        EndPaint(hwnd, &ps);
    }
}

pub unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        BM_CLICK => {
            send(hwnd as usize, WM_LBUTTONDOWN, MK_LBUTTON as WPARAM, 0);
            send(hwnd as usize, WM_LBUTTONUP, 0, 0);
            0
        }
        WM_LBUTTONDOWN => {
            with_window(hwnd, |w| w.pressed = true);
            invalidate(hwnd);
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(hwnd);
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
            invalidate(hwnd);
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
