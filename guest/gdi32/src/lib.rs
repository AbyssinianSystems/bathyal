// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Bathyal's guest `gdi32.dll`, original code written from the documented GDI
//! behavior and from captures on Windows (`tests/expected/gdi_*`).
//!
//! GDI objects live in this DLL, in-process (ADR-016): memory DCs, 32-bit
//! uncompressed DIB sections and solid brushes, drawn in software. Only what test
//! programs call is implemented; other argument combinations log as not
//! implemented.
//!
//! Handles index a fixed table of 10,000 objects, the default per-process GDI
//! object quota on Windows. Slots 0 and 1 hold the stock objects a new memory DC
//! starts with: a 1x1 monochrome bitmap and the white brush.

#![no_std]
#![allow(non_snake_case)]

use core::ffi::c_void;
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{COLORREF, FALSE, HANDLE, TRUE};
use windows_sys::Win32::Graphics::Gdi::{
    BITMAPINFO, BI_RGB, CLR_INVALID, DIB_RGB_COLORS, DIB_USAGE, HBITMAP, HBRUSH, HDC, HGDIOBJ, PATCOPY, ROP_CODE,
};

#[path = "../../rt.rs"]
mod rt;

#[path = "../../mem.rs"]
#[macro_use]
mod mem;
mem_private!();

#[path = "../../lock.rs"]
mod lock;
use lock::Locked;

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn BathyalNotImplemented(name: *const u8, len: usize) -> i32;
}

#[cfg_attr(target_arch = "x86", link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> BOOL;
}

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;

fn not_implemented(name: &str) {
    // SAFETY: plain ntdll call with a valid string.
    unsafe { BathyalNotImplemented(name.as_ptr(), name.len()) };
}

// ---- object table ----

#[derive(Clone, Copy)]
struct Dc {
    bitmap: usize,
    brush: usize,
}

#[derive(Clone, Copy)]
struct Bitmap {
    /// The pixels, 32 bits each, or 0 for the stock bitmap, which has none.
    bits: usize,
    width: i32,
    height: i32,
    top_down: bool,
}

#[derive(Clone, Copy)]
enum Object {
    Free,
    Dc(Dc),
    Bitmap(Bitmap),
    /// A solid brush and its color.
    Brush(COLORREF),
}

const MAX_OBJECTS: usize = 10_000;
/// Handles are this plus the slot number, so none is null or a small integer.
const HANDLE_BASE: usize = 0x0001_0000;
const STOCK_BITMAP: usize = HANDLE_BASE;
const STOCK_BRUSH: usize = HANDLE_BASE + 1;

struct Table {
    objects: [Object; MAX_OBJECTS],
    initialized: bool,
}

static TABLE: Locked<Table> = Locked::new(Table { objects: [Object::Free; MAX_OBJECTS], initialized: false });

impl Table {
    fn init(&mut self) {
        if !self.initialized {
            self.initialized = true;
            self.objects[0] = Object::Bitmap(Bitmap { bits: 0, width: 1, height: 1, top_down: false });
            self.objects[1] = Object::Brush(0x00FF_FFFF);
        }
    }

    fn get(&mut self, handle: usize) -> Option<&mut Object> {
        self.init();
        let slot = handle.checked_sub(HANDLE_BASE)?;
        self.objects.get_mut(slot).filter(|o| !matches!(o, Object::Free))
    }

    fn insert(&mut self, object: Object) -> usize {
        self.init();
        match self.objects.iter().position(|o| matches!(o, Object::Free)) {
            Some(slot) => {
                self.objects[slot] = object;
                HANDLE_BASE + slot
            }
            None => 0,
        }
    }

    fn dc(&mut self, handle: usize) -> Option<Dc> {
        match self.get(handle)? {
            Object::Dc(dc) => Some(*dc),
            _ => None,
        }
    }

    /// The bitmap selected into a DC.
    fn target(&mut self, dc: usize) -> Option<Bitmap> {
        let dc = self.dc(dc)?;
        match self.get(dc.bitmap)? {
            Object::Bitmap(b) => Some(*b),
            _ => None,
        }
    }
}

fn is_stock(handle: usize) -> bool {
    handle == STOCK_BITMAP || handle == STOCK_BRUSH
}

// ---- pixels ----

/// The 32-bit DIB pixel for a COLORREF: 0x00RRGGBB from 0x00BBGGRR.
fn pixel(color: COLORREF) -> u32 {
    ((color & 0xFF) << 16) | (color & 0xFF00) | ((color >> 16) & 0xFF)
}

fn color(pixel: u32) -> COLORREF {
    ((pixel & 0xFF) << 16) | (pixel & 0xFF00) | ((pixel >> 16) & 0xFF)
}

impl Bitmap {
    /// The address of the pixel at device coordinates, if it lies in the bitmap.
    fn at(&self, x: i32, y: i32) -> Option<*mut u32> {
        if self.bits == 0 || x < 0 || y < 0 || x >= self.width || y >= self.height {
            return None;
        }
        let row = if self.top_down { y } else { self.height - 1 - y };
        Some((self.bits as *mut u32).wrapping_add(row as usize * self.width as usize + x as usize))
    }
}

// ---- exports ----

/// A memory DC with the stock 1x1 bitmap and the white brush selected. The DC
/// argument is not used: there is no screen DC yet.
#[unsafe(no_mangle)]
pub extern "system" fn CreateCompatibleDC(_dc: HDC) -> HDC {
    TABLE.with(|t| t.insert(Object::Dc(Dc { bitmap: STOCK_BITMAP, brush: STOCK_BRUSH }))) as HDC
}

/// 32-bit uncompressed DIB sections in memory, top-down or bottom-up. The pixels
/// start zeroed.
///
/// # Safety
/// `info` must point to a BITMAPINFO, and `bits` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateDIBSection(
    _dc: HDC,
    info: *const BITMAPINFO,
    usage: DIB_USAGE,
    bits: *mut *mut c_void,
    section: HANDLE,
    _offset: u32,
) -> HBITMAP {
    if !bits.is_null() {
        // SAFETY: caller contract.
        unsafe { *bits = ptr::null_mut() };
    }
    if info.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: checked non-null; caller contract.
    let h = unsafe { (*info).bmiHeader };
    if !section.is_null() || usage != DIB_RGB_COLORS || h.biBitCount != 32 || h.biCompression != BI_RGB {
        not_implemented("gdi32.CreateDIBSection other than 32-bit BI_RGB in memory");
        return ptr::null_mut();
    }
    if h.biWidth <= 0 || h.biHeight == 0 || h.biPlanes != 1 {
        return ptr::null_mut();
    }
    let height = h.biHeight.unsigned_abs() as usize;
    let Some(size) = (h.biWidth as usize).checked_mul(height).and_then(|n| n.checked_mul(4)) else {
        return ptr::null_mut();
    };
    // SAFETY: plain kernel32 call; fresh committed pages are zeroed.
    let memory = unsafe { VirtualAlloc(ptr::null_mut(), size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
    if memory.is_null() {
        return ptr::null_mut();
    }
    let bitmap = Bitmap { bits: memory as usize, width: h.biWidth, height: height as i32, top_down: h.biHeight < 0 };
    let handle = TABLE.with(|t| t.insert(Object::Bitmap(bitmap)));
    if handle == 0 {
        // SAFETY: the allocation above.
        unsafe { VirtualFree(memory, 0, MEM_RELEASE) };
        return ptr::null_mut();
    }
    if !bits.is_null() {
        // SAFETY: caller contract.
        unsafe { *bits = memory };
    }
    handle as HBITMAP
}

#[unsafe(no_mangle)]
pub extern "system" fn CreateSolidBrush(color: COLORREF) -> HBRUSH {
    TABLE.with(|t| t.insert(Object::Brush(color & 0x00FF_FFFF))) as HBRUSH
}

/// Select a bitmap or brush into a DC. Returns the one it replaces, or null.
#[unsafe(no_mangle)]
pub extern "system" fn SelectObject(dc: HDC, object: HGDIOBJ) -> HGDIOBJ {
    TABLE.with(|t| {
        let kind = match t.get(object as usize)? {
            Object::Bitmap(_) => 0,
            Object::Brush(_) => 1,
            _ => return None,
        };
        let Object::Dc(d) = t.get(dc as usize)? else { return None };
        let slot = if kind == 0 { &mut d.bitmap } else { &mut d.brush };
        Some(core::mem::replace(slot, object as usize))
    })
    .unwrap_or(0) as HGDIOBJ
}

/// PATCOPY only: fill a rectangle with the DC's brush, clipped to its bitmap.
#[unsafe(no_mangle)]
pub extern "system" fn PatBlt(dc: HDC, x: i32, y: i32, w: i32, h: i32, rop: ROP_CODE) -> BOOL {
    if rop != PATCOPY {
        not_implemented("gdi32.PatBlt with a raster operation other than PATCOPY");
        return FALSE;
    }
    let target = TABLE.with(|t| {
        let d = t.dc(dc as usize)?;
        let Some(Object::Brush(c)) = t.get(d.brush) else { return None };
        let c = *c;
        Some((t.target(dc as usize)?, c))
    });
    let Some((bitmap, brush)) = target else { return FALSE };
    let (x0, x1) = if w < 0 { (x.saturating_add(w), x) } else { (x, x.saturating_add(w)) };
    let (y0, y1) = if h < 0 { (y.saturating_add(h), y) } else { (y, y.saturating_add(h)) };
    let value = pixel(brush);
    for py in y0.max(0)..y1.min(bitmap.height) {
        for px in x0.max(0)..x1.min(bitmap.width) {
            if let Some(p) = bitmap.at(px, py) {
                // SAFETY: inside the bitmap's pixels.
                unsafe { *p = value };
            }
        }
    }
    TRUE
}

/// Returns the color set, or CLR_INVALID outside the bitmap.
#[unsafe(no_mangle)]
pub extern "system" fn SetPixel(dc: HDC, x: i32, y: i32, color: COLORREF) -> COLORREF {
    match TABLE.with(|t| t.target(dc as usize)).and_then(|b| b.at(x, y)) {
        Some(p) => {
            // SAFETY: inside the bitmap's pixels.
            unsafe { *p = pixel(color) };
            color & 0x00FF_FFFF
        }
        None => CLR_INVALID,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetPixel(dc: HDC, x: i32, y: i32) -> COLORREF {
    match TABLE.with(|t| t.target(dc as usize)).and_then(|b| b.at(x, y)) {
        // SAFETY: inside the bitmap's pixels.
        Some(p) => color(unsafe { *p }),
        None => CLR_INVALID,
    }
}

/// Drawing is never batched, so there is nothing to flush.
#[unsafe(no_mangle)]
pub extern "system" fn GdiFlush() -> BOOL {
    TRUE
}

/// Free a bitmap or brush. Stock objects stay and report success.
#[unsafe(no_mangle)]
pub extern "system" fn DeleteObject(object: HGDIOBJ) -> BOOL {
    let handle = object as usize;
    let freed = TABLE.with(|t| {
        let o = t.get(handle)?;
        if is_stock(handle) {
            return Some(None);
        }
        let memory = match *o {
            Object::Bitmap(b) => b.bits,
            Object::Brush(_) => 0,
            _ => return None,
        };
        *o = Object::Free;
        Some(Some(memory))
    });
    match freed {
        None => FALSE,
        Some(memory) => {
            if let Some(memory) = memory.filter(|&m| m != 0) {
                // SAFETY: the DIB section's own allocation, now unreferenced.
                unsafe { VirtualFree(memory as *mut c_void, 0, MEM_RELEASE) };
            }
            TRUE
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteDC(dc: HDC) -> BOOL {
    TABLE.with(|t| match t.get(dc as usize) {
        Some(o @ Object::Dc(_)) => {
            *o = Object::Free;
            TRUE
        }
        _ => FALSE,
    })
}
