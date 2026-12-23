// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Bathyal's guest `user32.dll`, original code written from the documented Win32
//! behavior and from captures on Windows (`tests/expected/window_*`).
//!
//! Window classes, windows and message queues live in this DLL, in-process
//! (ADR-016). Only what test programs call is implemented; other exports are not
//! present, and an unexpected argument combination logs as not implemented.
//!
//! Locking: one lock guards [`State`]. It is never held while a window procedure
//! runs, because window procedures call back into user32.

#![no_std]
#![allow(non_snake_case)]

extern crate alloc;

use core::ffi::c_void;
use core::ptr;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use windows_sys::core::{BOOL, PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_CANNOT_FIND_WND_CLASS, ERROR_CLASS_ALREADY_EXISTS, ERROR_CLASS_DOES_NOT_EXIST,
    ERROR_CONTROL_ID_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_INVALID_WINDOW_HANDLE, ERROR_TLW_WITH_WSCHILD, FALSE, HANDLE,
    HINSTANCE, HWND, LPARAM, LRESULT, RECT, TRUE, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{HBRUSH, HDC, HGDIOBJ, PATCOPY, ROP_CODE};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VIRTUAL_KEY, VK_BACK, VK_ESCAPE, VK_RETURN, VK_SPACE, VK_TAB};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CREATESTRUCTW, CW_USEDEFAULT, HMENU, MSG, PM_REMOVE, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_CREATE, WM_DESTROY,
    WM_CHAR, WM_DWMNCRENDERINGCHANGED, WM_GETTEXT, WM_GETTEXTLENGTH, WM_SYSCHAR, WM_KEYDOWN, WM_KEYUP, WM_NCCREATE, WM_NCDESTROY, WM_PARENTNOTIFY, WM_QUIT, WM_SETTEXT,
    WM_SYSKEYDOWN, WM_SYSKEYUP, WNDCLASSEXW, WNDPROC, WS_BORDER, WS_CHILD, WS_DLGFRAME, WS_EX_NOPARENTNOTIFY,
    WS_EX_WINDOWEDGE, WS_THICKFRAME, WS_VISIBLE,
};

#[path = "../../rt.rs"]
mod rt;

#[path = "../../mem.rs"]
#[macro_use]
mod mem;
mem_private!();

mod button;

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
    fn GetProcessHeap() -> HANDLE;
    fn HeapAlloc(heap: HANDLE, flags: u32, size: usize) -> *mut c_void;
    fn HeapFree(heap: HANDLE, flags: u32, block: *mut c_void) -> BOOL;
    fn SetLastError(error: u32);
    fn GetCurrentThreadId() -> u32;
    fn CreateEventW(attributes: *const c_void, manual: BOOL, initial: BOOL, name: PCWSTR) -> HANDLE;
    fn SetEvent(event: HANDLE) -> BOOL;
    fn WaitForSingleObject(handle: HANDLE, milliseconds: u32) -> u32;
}

#[cfg_attr(target_arch = "x86", link(name = "gdi32", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "gdi32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn SelectObject(dc: HDC, object: HGDIOBJ) -> HGDIOBJ;
    fn PatBlt(dc: HDC, x: i32, y: i32, w: i32, h: i32, rop: ROP_CODE) -> BOOL;
}

const INFINITE: u32 = u32::MAX;

/// Log on the host that a function or argument combination is not implemented.
fn not_implemented(name: &str) {
    // SAFETY: plain ntdll call with a valid string.
    unsafe { BathyalNotImplemented(name.as_ptr(), name.len()) };
}

fn set_last_error(error: u32) {
    // SAFETY: plain kernel32 call.
    unsafe { SetLastError(error) };
}

fn current_thread() -> u32 {
    // SAFETY: plain kernel32 call.
    unsafe { GetCurrentThreadId() }
}

// ---- heap ----

/// Rust allocations come from the process heap. HeapAlloc aligns blocks to
/// MEMORY_ALLOCATION_ALIGNMENT (16 on x64, 8 on x86); larger alignments fail.
struct ProcessHeap;

const HEAP_ALIGN: usize = if cfg!(target_arch = "x86") { 8 } else { 16 };

// SAFETY: HeapAlloc returns blocks aligned to HEAP_ALIGN, and larger alignments are
// refused with null.
unsafe impl core::alloc::GlobalAlloc for ProcessHeap {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        if layout.align() > HEAP_ALIGN {
            return ptr::null_mut();
        }
        // SAFETY: plain kernel32 calls.
        unsafe { HeapAlloc(GetProcessHeap(), 0, layout.size()) as *mut u8 }
    }

    unsafe fn dealloc(&self, block: *mut u8, _: core::alloc::Layout) {
        // SAFETY: `block` came from alloc above.
        unsafe { HeapFree(GetProcessHeap(), 0, block as *mut c_void) };
    }
}

#[global_allocator]
static HEAP: ProcessHeap = ProcessHeap;

// Precompiled `alloc` references the unwinder's resume routine, which would link
// libgcc's unwinder and its kernel32 and msvcrt imports. Guest DLLs never unwind
// (panic = "abort"); trap if it is ever called.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl _Unwind_Resume", "_Unwind_Resume:", "ud2");
#[cfg(target_arch = "x86")]
core::arch::global_asm!(".globl __Unwind_Resume", "__Unwind_Resume:", "ud2");

// Precompiled `core` calls strlen, which would otherwise import msvcrt.dll.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl strlen",
    "strlen:",
    "mov rax, rcx",
    "2:",
    "cmp byte ptr [rax], 0",
    "je 3f",
    "inc rax",
    "jmp 2b",
    "3:",
    "sub rax, rcx",
    "ret",
);
#[cfg(target_arch = "x86")]
core::arch::global_asm!(
    ".globl _strlen",
    "_strlen:",
    "mov ecx, [esp + 4]",
    "mov eax, ecx",
    "2:",
    "cmp byte ptr [eax], 0",
    "je 3f",
    "inc eax",
    "jmp 2b",
    "3:",
    "sub eax, ecx",
    "ret",
);

// ---- state ----

struct Class {
    atom: u16,
    name: Vec<u16>,
    style: u32,
    proc: usize,
    cls_extra: i32,
    wnd_extra: i32,
    instance: usize,
    icon: usize,
    cursor: usize,
    background: usize,
    menu_name: usize,
    icon_small: usize,
    /// Registered by user32 itself (BUTTON): found whatever instance is asked for.
    system: bool,
}

pub(crate) struct Window {
    hwnd: usize,
    class: usize,
    proc: usize,
    style: u32,
    exstyle: u32,
    /// The parent of a child window, else 0.
    parent: usize,
    /// The owner of a top-level window, else 0.
    owner: usize,
    /// A child's control id (CreateWindowExW's hMenu).
    id: usize,
    text: Vec<u16>,
    cx: i32,
    cy: i32,
    thread: u32,
    /// WM_DESTROY has been sent: DestroyWindow on it again does nothing.
    destroying: bool,
    /// BUTTON: the left button went down on it and has not come up yet.
    pub(crate) pressed: bool,
}

struct Queue {
    thread: u32,
    /// Auto-reset event, set when a message is posted to this thread.
    event: HANDLE,
    posted: VecDeque<MSG>,
    /// PostQuitMessage's exit code, until WM_QUIT is retrieved.
    quit: Option<i32>,
}

struct State {
    classes: Vec<Class>,
    next_atom: u16,
    /// Windows by slot; a slot's HWND carries a reuse counter in its high bits.
    windows: Vec<Option<Window>>,
    next_unique: usize,
    queues: Vec<Queue>,
    initialized: bool,
}

static STATE: Locked<State> = Locked::new(State {
    classes: Vec::new(),
    next_atom: 0xC000,
    windows: Vec::new(),
    next_unique: 1,
    queues: Vec::new(),
    initialized: false,
});

impl State {
    fn window(&self, hwnd: usize) -> Option<&Window> {
        let slot = (hwnd & 0xFFFF).checked_sub(1)?;
        self.windows.get(slot)?.as_ref().filter(|w| w.hwnd == hwnd)
    }

    fn window_mut(&mut self, hwnd: usize) -> Option<&mut Window> {
        let slot = (hwnd & 0xFFFF).checked_sub(1)?;
        self.windows.get_mut(slot)?.as_mut().filter(|w| w.hwnd == hwnd)
    }

    fn insert(&mut self, mut window: Window) -> Option<usize> {
        let slot = match self.windows.iter().position(Option::is_none) {
            Some(slot) => slot,
            None if self.windows.len() < 0xFFFF => {
                self.windows.push(None);
                self.windows.len() - 1
            }
            None => return None,
        };
        window.hwnd = (self.next_unique & 0x7FFF) << 16 | (slot + 1);
        self.next_unique += 1;
        let hwnd = window.hwnd;
        self.windows[slot] = Some(window);
        Some(hwnd)
    }

    fn remove(&mut self, hwnd: usize) {
        if let Some(slot) = (hwnd & 0xFFFF).checked_sub(1) {
            if self.window(hwnd).is_some() {
                self.windows[slot] = None;
            }
        }
        for q in &mut self.queues {
            q.posted.retain(|m| m.hwnd as usize != hwnd);
        }
    }

    /// Children of `hwnd`, in creation order of their slots.
    fn children(&self, hwnd: usize) -> Vec<usize> {
        self.windows.iter().flatten().filter(|w| w.parent == hwnd).map(|w| w.hwnd).collect()
    }

    fn is_descendant(&self, ancestor: usize, mut hwnd: usize) -> bool {
        while let Some(w) = self.window(hwnd) {
            if w.parent == ancestor {
                return true;
            }
            hwnd = w.parent;
        }
        false
    }

    fn queue(&mut self, thread: u32) -> &mut Queue {
        let i = match self.queues.iter().position(|q| q.thread == thread) {
            Some(i) => i,
            None => {
                // SAFETY: plain kernel32 call: an unnamed auto-reset event.
                let event = unsafe { CreateEventW(ptr::null(), FALSE, FALSE, ptr::null()) };
                self.queues.push(Queue { thread, event, posted: VecDeque::new(), quit: None });
                self.queues.len() - 1
            }
        };
        &mut self.queues[i]
    }

    /// Find a class for `name` (a string or an atom) visible to `instance`.
    fn find_class(&self, name: PCWSTR, instance: usize) -> Option<usize> {
        let key = name as usize;
        let matches = |c: &Class| {
            if key <= 0xFFFF {
                c.atom as usize == key
            } else {
                // SAFETY: a NUL-terminated string from the caller.
                eq_ignore_case(&c.name, unsafe { wide(name) })
            }
        };
        self.classes
            .iter()
            .position(|c| !c.system && c.instance == instance && matches(c))
            .or_else(|| self.classes.iter().position(|c| c.system && matches(c)))
    }

    fn register_system_classes(&mut self) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        let atom = self.next_atom;
        self.next_atom += 1;
        self.classes.push(Class {
            atom,
            name: "Button".encode_utf16().collect(),
            style: 0,
            proc: button::wndproc as usize,
            cls_extra: 0,
            wnd_extra: 0,
            instance: 0,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: 0,
            icon_small: 0,
            system: true,
        });
    }
}

/// Run `f` on the window, or fail with ERROR_INVALID_WINDOW_HANDLE.
pub(crate) fn with_window<R>(hwnd: HWND, f: impl FnOnce(&mut Window) -> R) -> Option<R> {
    let r = STATE.with(|s| s.window_mut(hwnd as usize).map(f));
    if r.is_none() {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    }
    r
}

/// The code units of a NUL-terminated string.
///
/// # Safety
/// `s` must point to a NUL-terminated UTF-16 string.
unsafe fn wide<'a>(s: PCWSTR) -> &'a [u16] {
    let mut n = 0;
    // SAFETY: caller contract.
    unsafe {
        while *s.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(s, n)
    }
}

/// Class names compare without regard to ASCII case.
fn eq_ignore_case(a: &[u16], b: &[u16]) -> bool {
    let lower = |c: u16| if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c };
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| lower(x) == lower(y))
}

/// Copy `text` into a caller buffer of `max` code units with a NUL, truncating.
/// Returns the code units copied, without the NUL.
fn copy_out(text: &[u16], buf: PWSTR, max: usize) -> usize {
    if buf.is_null() || max == 0 {
        return 0;
    }
    let n = text.len().min(max - 1);
    // SAFETY: the caller's buffer holds `max` code units.
    unsafe {
        ptr::copy_nonoverlapping(text.as_ptr(), buf, n);
        *buf.add(n) = 0;
    }
    n
}

fn call_proc(proc: usize, hwnd: usize, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // SAFETY: `proc` is a window procedure registered with a class or installed by
    // user32, with the documented WNDPROC signature.
    unsafe {
        let f: WNDPROC = core::mem::transmute::<usize, WNDPROC>(proc);
        match f {
            Some(f) => f(hwnd as HWND, msg, wp, lp),
            None => 0,
        }
    }
}

/// Send a message: call the window procedure now, on this thread.
pub(crate) fn send(hwnd: usize, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let Some((proc, thread)) = with_window(hwnd as HWND, |w| (w.proc, w.thread)) else {
        return 0;
    };
    if thread != current_thread() {
        not_implemented("user32.SendMessageW to another thread's window");
        return 0;
    }
    call_proc(proc, hwnd, msg, wp, lp)
}

// ---- classes ----

/// # Safety
/// `wc` must be null or point to a WNDCLASSEXW whose strings are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RegisterClassExW(wc: *const WNDCLASSEXW) -> u16 {
    if wc.is_null() || unsafe { (*wc).cbSize } as usize != core::mem::size_of::<WNDCLASSEXW>() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: checked non-null; the caller passes a WNDCLASSEXW.
    let wc = unsafe { &*wc };
    if (wc.lpszClassName as usize) <= 0xFFFF {
        not_implemented("user32.RegisterClassExW with an atom for a name");
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: a NUL-terminated class name.
    let name = unsafe { wide(wc.lpszClassName) };
    let instance = wc.hInstance as usize;
    let r = STATE.with(|s| {
        s.register_system_classes();
        if s.classes.iter().any(|c| !c.system && c.instance == instance && eq_ignore_case(&c.name, name)) {
            return Err(ERROR_CLASS_ALREADY_EXISTS);
        }
        let atom = s.next_atom;
        s.next_atom = s.next_atom.wrapping_add(1);
        s.classes.push(Class {
            atom,
            name: name.to_vec(),
            style: wc.style,
            proc: wc.lpfnWndProc.map_or(0, |p| p as usize),
            cls_extra: wc.cbClsExtra,
            wnd_extra: wc.cbWndExtra,
            instance,
            icon: wc.hIcon as usize,
            cursor: wc.hCursor as usize,
            background: wc.hbrBackground as usize,
            menu_name: wc.lpszMenuName as usize,
            icon_small: wc.hIconSm as usize,
            system: false,
        });
        Ok(atom)
    });
    r.unwrap_or_else(|e| {
        set_last_error(e);
        0
    })
}

/// Returns the class atom, as Windows does, or 0.
///
/// # Safety
/// `name` must be an atom or a NUL-terminated string; `out` must be null or point to a WNDCLASSEXW.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetClassInfoExW(instance: HINSTANCE, name: PCWSTR, out: *mut WNDCLASSEXW) -> BOOL {
    if out.is_null() || name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    let found = STATE.with(|s| {
        s.register_system_classes();
        let c = &s.classes[s.find_class(name, instance as usize)?];
        // SAFETY: checked non-null; the caller's WNDCLASSEXW.
        unsafe {
            let out = &mut *out;
            out.style = c.style;
            out.lpfnWndProc = core::mem::transmute::<usize, WNDPROC>(c.proc);
            out.cbClsExtra = c.cls_extra;
            out.cbWndExtra = c.wnd_extra;
            out.hInstance = c.instance as HINSTANCE;
            out.hIcon = c.icon as _;
            out.hCursor = c.cursor as _;
            out.hbrBackground = c.background as _;
            out.lpszMenuName = c.menu_name as PCWSTR;
            out.lpszClassName = name;
            out.hIconSm = c.icon_small as _;
        }
        Some(c.atom)
    });
    match found {
        Some(atom) => atom as BOOL,
        None => {
            set_last_error(ERROR_CLASS_DOES_NOT_EXIST);
            FALSE
        }
    }
}

// ---- windows ----

/// # Safety
/// `class` must be an atom or a NUL-terminated string, and `name` null or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CreateWindowExW(
    exstyle: WINDOW_EX_STYLE,
    class: PCWSTR,
    name: PCWSTR,
    style: WINDOW_STYLE,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    parent: HWND,
    menu: HMENU,
    instance: HINSTANCE,
    param: *const c_void,
) -> HWND {
    if x == CW_USEDEFAULT || cx == CW_USEDEFAULT {
        not_implemented("user32.CreateWindowExW with CW_USEDEFAULT");
    }
    let child = style & WS_CHILD != 0;
    // Observed on Windows: a window with a dialog or sizing frame gets
    // WS_EX_WINDOWEDGE (window_basic). Other edge rules are not captured yet.
    let exstyle = if style & (WS_DLGFRAME | WS_THICKFRAME) != 0 { exstyle | WS_EX_WINDOWEDGE } else { exstyle };
    if !child && !menu.is_null() {
        not_implemented("user32.CreateWindowExW with a menu");
    }
    let me = current_thread();
    let created = STATE.with(|s| {
        s.register_system_classes();
        let class = s.find_class(class, instance as usize).ok_or(ERROR_CANNOT_FIND_WND_CLASS)?;
        let parent = parent as usize;
        if child && s.window(parent).is_none() {
            return Err(ERROR_TLW_WITH_WSCHILD);
        }
        if !child && parent != 0 && s.window(parent).is_none() {
            return Err(ERROR_INVALID_WINDOW_HANDLE);
        }
        let window = Window {
            hwnd: 0,
            class,
            proc: s.classes[class].proc,
            style,
            exstyle,
            parent: if child { parent } else { 0 },
            owner: if child { 0 } else { parent },
            id: if child { menu as usize } else { 0 },
            text: Vec::new(),
            cx,
            cy,
            thread: me,
            destroying: false,
            pressed: false,
        };
        s.insert(window).ok_or(ERROR_INVALID_PARAMETER)
    });
    let hwnd = match created {
        Ok(c) => c,
        Err(e) => {
            set_last_error(e);
            return ptr::null_mut();
        }
    };
    let cs = CREATESTRUCTW {
        lpCreateParams: param as *mut c_void,
        hInstance: instance,
        hMenu: menu,
        hwndParent: parent,
        cy,
        cx,
        y,
        x,
        style: style as i32,
        lpszName: name,
        lpszClass: class,
        dwExStyle: exstyle,
    };
    let lp = &cs as *const CREATESTRUCTW as LPARAM;
    if send(hwnd, WM_NCCREATE, 0, lp) == 0 {
        destroy(hwnd, false);
        return ptr::null_mut();
    }
    if send(hwnd, WM_CREATE, 0, lp) == -1 {
        destroy(hwnd, false);
        return ptr::null_mut();
    }
    if child && exstyle & WS_EX_NOPARENTNOTIFY == 0 {
        let id = menu as usize & 0xFFFF;
        send(parent as usize, WM_PARENTNOTIFY, (id << 16) | WM_CREATE as usize, hwnd as LPARAM);
    }
    if !child {
        // Observed on Windows (window_keys): the desktop compositor posts a new
        // top-level window WM_DWMNCRENDERINGCHANGED, wParam TRUE (rendering on).
        // Captured only for WS_OVERLAPPEDWINDOW so far.
        PostMessageW(hwnd as HWND, WM_DWMNCRENDERINGCHANGED, TRUE as WPARAM, 0);
    }
    hwnd as HWND
}

/// Destroy a window and its children: WM_DESTROY parent first, then WM_NCDESTROY
/// children first, as Windows sends them.
fn destroy(hwnd: usize, notify_parent: bool) {
    if notify_parent {
        let info = STATE.with(|s| s.window(hwnd).map(|w| (w.parent, w.id, w.exstyle)));
        if let Some((parent, id, exstyle)) = info {
            if parent != 0 && exstyle & WS_EX_NOPARENTNOTIFY == 0 {
                send(parent, WM_PARENTNOTIFY, ((id & 0xFFFF) << 16) | WM_DESTROY as usize, hwnd as LPARAM);
            }
        }
    }
    send_destroy(hwnd);
    send_ncdestroy(hwnd);
}

fn send_destroy(hwnd: usize) {
    if STATE.with(|s| s.window_mut(hwnd).map(|w| w.destroying = true)).is_none() {
        return;
    }
    send(hwnd, WM_DESTROY, 0, 0);
    for child in STATE.with(|s| s.children(hwnd)) {
        send_destroy(child);
    }
}

fn send_ncdestroy(hwnd: usize) {
    for child in STATE.with(|s| s.children(hwnd)) {
        send_ncdestroy(child);
    }
    if STATE.with(|s| s.window(hwnd).is_some()) {
        send(hwnd, WM_NCDESTROY, 0, 0);
        STATE.with(|s| s.remove(hwnd));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn DestroyWindow(hwnd: HWND) -> BOOL {
    let Some((thread, destroying)) = with_window(hwnd, |w| (w.thread, w.destroying)) else {
        return FALSE;
    };
    if thread != current_thread() {
        set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if !destroying {
        destroy(hwnd as usize, true);
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn IsWindow(hwnd: HWND) -> BOOL {
    STATE.with(|s| s.window(hwnd as usize).is_some()) as BOOL
}

/// Visible when it and every ancestor have WS_VISIBLE.
#[unsafe(no_mangle)]
pub extern "system" fn IsWindowVisible(hwnd: HWND) -> BOOL {
    STATE.with(|s| {
        let mut h = hwnd as usize;
        loop {
            match s.window(h) {
                Some(w) if w.style & WS_VISIBLE != 0 => {
                    if w.parent == 0 {
                        return TRUE;
                    }
                    h = w.parent;
                }
                _ => return FALSE,
            }
        }
    })
}

/// A child's parent, else a top-level window's owner.
#[unsafe(no_mangle)]
pub extern "system" fn GetParent(hwnd: HWND) -> HWND {
    with_window(hwnd, |w| if w.parent != 0 { w.parent } else { w.owner }).unwrap_or(0) as HWND
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDlgCtrlID(hwnd: HWND) -> i32 {
    with_window(hwnd, |w| if w.parent != 0 { w.id as i32 } else { 0 }).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDlgItem(hwnd: HWND, id: i32) -> HWND {
    let found = STATE.with(|s| {
        s.window(hwnd as usize)?;
        Some(s.windows.iter().flatten().find(|w| w.parent == hwnd as usize && w.id as i32 == id).map(|w| w.hwnd))
    });
    match found {
        None => {
            set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            ptr::null_mut()
        }
        Some(None) => {
            set_last_error(ERROR_CONTROL_ID_NOT_FOUND);
            ptr::null_mut()
        }
        Some(Some(h)) => h as HWND,
    }
}

/// # Safety
/// `buf` must be null or hold `max` code units.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetClassNameW(hwnd: HWND, buf: PWSTR, max: i32) -> i32 {
    let max = max.max(0) as usize;
    STATE.with(|s| {
        let w = s.window(hwnd as usize)?;
        Some(copy_out(&s.classes[w.class].name, buf, max) as i32)
    })
    .unwrap_or_else(|| {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        0
    })
}

/// Sends WM_GETTEXT, as Windows does for a window of the calling process.
///
/// # Safety
/// `buf` must be null or hold `max` code units.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetWindowTextW(hwnd: HWND, buf: PWSTR, max: i32) -> i32 {
    if buf.is_null() || max <= 0 {
        return 0;
    }
    // SAFETY: the caller's buffer holds `max` code units.
    unsafe { *buf = 0 };
    if IsWindow(hwnd) == FALSE {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    send(hwnd as usize, WM_GETTEXT, max as usize, buf as LPARAM) as i32
}

/// The client area of a window without a frame is its whole size. Frames need
/// nonclient metrics, which no test has captured yet.
///
/// # Safety
/// `rect` must be null or point to a RECT.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetClientRect(hwnd: HWND, rect: *mut RECT) -> BOOL {
    let Some((style, cx, cy)) = with_window(hwnd, |w| (w.style, w.cx, w.cy)) else {
        return FALSE;
    };
    if rect.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if style & (WS_BORDER | WS_DLGFRAME | WS_THICKFRAME) != 0 {
        not_implemented("user32.GetClientRect on a window with a frame");
    }
    // SAFETY: checked non-null; the caller's RECT.
    unsafe { *rect = RECT { left: 0, top: 0, right: cx.max(0), bottom: cy.max(0) } };
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn DefWindowProcW(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_NCCREATE => {
            // SAFETY: WM_NCCREATE carries the CREATESTRUCTW.
            let name = unsafe { (*(lp as *const CREATESTRUCTW)).lpszName };
            if (name as usize) > 0xFFFF {
                // SAFETY: a NUL-terminated window name.
                let text = unsafe { wide(name) }.to_vec();
                with_window(hwnd, |w| w.text = text);
            }
            TRUE as LRESULT
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_GETTEXT => STATE.with(|s| s.window(hwnd as usize).map_or(0, |w| copy_out(&w.text, lp as PWSTR, wp) as LRESULT)),
        WM_GETTEXTLENGTH => STATE.with(|s| s.window(hwnd as usize).map_or(0, |w| w.text.len() as LRESULT)),
        WM_SETTEXT => {
            // SAFETY: WM_SETTEXT carries a NUL-terminated string or null.
            let text = if lp == 0 { Vec::new() } else { unsafe { wide(lp as PCWSTR) }.to_vec() };
            with_window(hwnd, |w| w.text = text).is_some() as LRESULT
        }
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn SendMessageW(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if hwnd as usize == 0xFFFF {
        not_implemented("user32.SendMessageW to HWND_BROADCAST");
        return 0;
    }
    send(hwnd as usize, msg, wp, lp)
}

// ---- message queues ----

/// Post to the queue of the window's thread, or to the calling thread's queue when
/// `hwnd` is null.
#[unsafe(no_mangle)]
pub extern "system" fn PostMessageW(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> BOOL {
    let event = STATE.with(|s| {
        let thread = if hwnd.is_null() { current_thread() } else { s.window(hwnd as usize)?.thread };
        let q = s.queue(thread);
        q.posted.push_back(MSG { hwnd, message: msg, wParam: wp, lParam: lp, ..MSG::default() });
        Some(q.event)
    });
    match event {
        Some(event) => {
            // SAFETY: the queue's event handle.
            unsafe { SetEvent(event) };
            TRUE
        }
        None => {
            set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            FALSE
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn PostQuitMessage(code: i32) {
    STATE.with(|s| s.queue(current_thread()).quit = Some(code));
}

/// Take the calling thread's next message matching the filters, if any.
fn peek(out: &mut MSG, filter: HWND, min: u32, max: u32, remove: bool) -> bool {
    let me = current_thread();
    STATE.with(|s| {
        let in_range = |m: u32| (min == 0 && max == 0) || (min <= m && m <= max);
        let filter = filter as usize;
        let hwnd_ok = |s: &State, h: usize| match filter {
            0 => true,
            usize::MAX => h == 0,
            f => h == f || s.is_descendant(f, h),
        };
        let found = {
            let state: &State = s;
            state
                .queues
                .iter()
                .find(|q| q.thread == me)
                .and_then(|q| q.posted.iter().position(|m| in_range(m.message) && hwnd_ok(state, m.hwnd as usize)))
        };
        let q = s.queue(me);
        if let Some(i) = found {
            *out = if remove { q.posted.remove(i).unwrap_or_default() } else { q.posted[i] };
            return true;
        }
        if let Some(code) = q.quit {
            if (filter == 0 || filter == usize::MAX) && in_range(WM_QUIT) {
                *out = MSG { message: WM_QUIT, wParam: code as WPARAM, ..MSG::default() };
                if remove {
                    q.quit = None;
                }
                return true;
            }
        }
        false
    })
}

/// # Safety
/// `msg` must be null or point to a MSG.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PeekMessageW(msg: *mut MSG, hwnd: HWND, min: u32, max: u32, flags: u32) -> BOOL {
    if msg.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    // SAFETY: checked non-null; the caller's MSG.
    peek(unsafe { &mut *msg }, hwnd, min, max, flags & PM_REMOVE != 0) as BOOL
}

/// Wait for a message. Returns 0 for WM_QUIT, else nonzero.
///
/// # Safety
/// `msg` must be null or point to a MSG.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetMessageW(msg: *mut MSG, hwnd: HWND, min: u32, max: u32) -> BOOL {
    if msg.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    loop {
        // SAFETY: checked non-null; the caller's MSG.
        let out = unsafe { &mut *msg };
        if peek(out, hwnd, min, max, true) {
            return (out.message != WM_QUIT) as BOOL;
        }
        let event = STATE.with(|s| s.queue(current_thread()).event);
        // SAFETY: the queue's event handle.
        unsafe { WaitForSingleObject(event, INFINITE) };
    }
}

/// # Safety
/// `msg` must be null or point to a MSG.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DispatchMessageW(msg: *const MSG) -> LRESULT {
    if msg.is_null() {
        return 0;
    }
    // SAFETY: checked non-null; the caller's MSG.
    let m = unsafe { &*msg };
    if m.hwnd.is_null() {
        return 0;
    }
    send(m.hwnd as usize, m.message, m.wParam, m.lParam)
}

/// The character a key produces with the US layout and no modifier down. Bathyal
/// keeps no keyboard state yet, so Shift, Ctrl and Caps Lock are always up.
fn key_char(vk: VIRTUAL_KEY) -> Option<u16> {
    match vk {
        0x41..=0x5A => Some(vk + 0x20),
        0x30..=0x39 => Some(vk),
        VK_SPACE | VK_RETURN | VK_BACK | VK_ESCAPE | VK_TAB => Some(vk),
        _ => None,
    }
}

/// A key press posts the character it produces, WM_CHAR or WM_SYSCHAR, with the
/// key message's lParam. Returns nonzero for every key message, translated or not
/// (window_keys capture).
///
/// # Safety
/// `msg` must be null or point to a MSG.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn TranslateMessage(msg: *const MSG) -> BOOL {
    if msg.is_null() {
        return FALSE;
    }
    // SAFETY: checked non-null; the caller's MSG.
    let m = unsafe { &*msg };
    let char_message = match m.message {
        WM_KEYDOWN => WM_CHAR,
        WM_SYSKEYDOWN => WM_SYSCHAR,
        WM_KEYUP | WM_SYSKEYUP => return TRUE,
        _ => return FALSE,
    };
    if let Some(c) = key_char(m.wParam as VIRTUAL_KEY) {
        PostMessageW(m.hwnd, char_message, c as WPARAM, m.lParam);
    }
    TRUE
}

// ---- painting ----

/// Fill a rectangle, right and bottom edges excluded, with a brush through gdi32.
/// A system color index (COLOR_* + 1) instead of a brush is not implemented.
///
/// # Safety
/// `rect` must be null or point to a RECT.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FillRect(dc: HDC, rect: *const RECT, brush: HBRUSH) -> i32 {
    if rect.is_null() {
        return 0;
    }
    if (brush as usize) <= 0xFF {
        not_implemented("user32.FillRect with a system color");
        return 0;
    }
    // SAFETY: checked non-null; caller contract.
    let r = unsafe { *rect };
    // SAFETY: plain gdi32 calls.
    unsafe {
        let old = SelectObject(dc, brush);
        if old.is_null() {
            return 0;
        }
        let ok = PatBlt(dc, r.left, r.top, r.right - r.left, r.bottom - r.top, PATCOPY);
        SelectObject(dc, old);
        ok
    }
}
