// SPDX-License-Identifier: GPL-3.0-or-later
//! memcpy, memmove, memset and memcmp for Bathyal's guest DLLs, in assembly so the
//! compiler cannot turn them into calls to themselves. Precompiled `core` calls them,
//! and Rust's MinGW link line would otherwise resolve them from msvcrt.dll.
//!
//! Windows x64 calling convention: arguments in rcx, rdx, r8; rdi and rsi are
//! callee-saved, so they are preserved around `rep movsb` / `rep stosb`.
//!
//! Include with `#[path = "../../mem.rs"] #[macro_use] mod mem;`, then either
//! `mem_exports!();` (ntdll and msvcrt export these on Windows) or `mem_private!();`.

macro_rules! memcpy_asm {
    () => {
        "mov rax, rcx
         push rdi
         push rsi
         mov rdi, rcx
         mov rsi, rdx
         mov rcx, r8
         rep movsb
         pop rsi
         pop rdi
         ret"
    };
}

macro_rules! memmove_asm {
    () => {
        "mov rax, rcx
         push rdi
         push rsi
         mov rdi, rcx
         mov rsi, rdx
         mov rcx, r8
         cmp rdi, rsi
         jbe 2f
         lea rsi, [rsi + rcx - 1]
         lea rdi, [rdi + rcx - 1]
         std
         rep movsb
         cld
         jmp 3f
         2:
         rep movsb
         3:
         pop rsi
         pop rdi
         ret"
    };
}

macro_rules! memset_asm {
    () => {
        "mov r9, rcx
         push rdi
         mov rdi, rcx
         mov eax, edx
         mov rcx, r8
         rep stosb
         pop rdi
         mov rax, r9
         ret"
    };
}

macro_rules! memcmp_asm {
    () => {
        "xor eax, eax
         test r8, r8
         jz 3f
         2:
         movzx eax, byte ptr [rcx]
         movzx r9d, byte ptr [rdx]
         sub eax, r9d
         jnz 3f
         inc rcx
         inc rdx
         dec r8
         jnz 2b
         3:
         ret"
    };
}

/// Define the four functions as exports.
#[allow(unused_macros)]
macro_rules! mem_exports {
    () => {
        /// # Safety
        /// `dst` and `src` must be valid for `n` bytes and not overlap.
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
            core::arch::naked_asm!(memcpy_asm!())
        }
        /// # Safety
        /// `dst` and `src` must be valid for `n` bytes; they may overlap.
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
            core::arch::naked_asm!(memmove_asm!())
        }
        /// # Safety
        /// `dst` must be valid for `n` bytes.
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn memset(dst: *mut u8, c: i32, n: usize) -> *mut u8 {
            core::arch::naked_asm!(memset_asm!())
        }
        /// # Safety
        /// `a` and `b` must be valid for `n` bytes.
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
            core::arch::naked_asm!(memcmp_asm!())
        }
    };
}

/// Define the four functions without exporting them.
#[allow(unused_macros)]
macro_rules! mem_private {
    () => {
        core::arch::global_asm!(concat!(".globl memcpy\nmemcpy:\n", memcpy_asm!()));
        core::arch::global_asm!(concat!(".globl memmove\nmemmove:\n", memmove_asm!()));
        core::arch::global_asm!(concat!(".globl memset\nmemset:\n", memset_asm!()));
        core::arch::global_asm!(concat!(".globl memcmp\nmemcmp:\n", memcmp_asm!()));
    };
}
