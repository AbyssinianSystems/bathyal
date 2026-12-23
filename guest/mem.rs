// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! memcpy, memmove, memset and memcmp for Bathyal's guest DLLs, in assembly so the
//! compiler cannot turn them into calls to themselves. Precompiled `core` calls them,
//! and Rust's MinGW link line would otherwise resolve them from msvcrt.dll. `mem_private!`
//! adds strlen and wcslen for the same reason: `core` calls strlen, and LLVM turns
//! loops that look for a terminator into calls to both.
//!
//! Windows x64 calling convention: arguments in rcx, rdx, r8; rdi and rsi are
//! callee-saved, so they are preserved around `rep movsb` / `rep stosb`. On x86 the
//! functions are cdecl: arguments on the stack, edi and esi callee-saved.
//!
//! Include with `#[path = "../../mem.rs"] #[macro_use] mod mem;`, then either
//! `mem_exports!();` (ntdll and msvcrt export these on Windows) or `mem_private!();`.

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86")]
macro_rules! memcpy_asm {
    () => {
        "push edi
         push esi
         mov edi, [esp + 12]
         mov esi, [esp + 16]
         mov ecx, [esp + 20]
         mov eax, edi
         rep movsb
         pop esi
         pop edi
         ret"
    };
}

#[cfg(target_arch = "x86")]
macro_rules! memmove_asm {
    () => {
        "push edi
         push esi
         mov edi, [esp + 12]
         mov esi, [esp + 16]
         mov ecx, [esp + 20]
         mov eax, edi
         cmp edi, esi
         jbe 2f
         lea esi, [esi + ecx - 1]
         lea edi, [edi + ecx - 1]
         std
         rep movsb
         cld
         jmp 3f
         2:
         rep movsb
         3:
         pop esi
         pop edi
         ret"
    };
}

#[cfg(target_arch = "x86")]
macro_rules! memset_asm {
    () => {
        "push edi
         mov edi, [esp + 8]
         mov eax, [esp + 12]
         mov ecx, [esp + 16]
         mov edx, edi
         rep stosb
         mov eax, edx
         pop edi
         ret"
    };
}

#[cfg(target_arch = "x86")]
macro_rules! memcmp_asm {
    () => {
        "push esi
         push edi
         mov esi, [esp + 12]
         mov edi, [esp + 16]
         mov ecx, [esp + 20]
         xor eax, eax
         test ecx, ecx
         jz 3f
         2:
         movzx eax, byte ptr [esi]
         movzx edx, byte ptr [edi]
         sub eax, edx
         jnz 3f
         inc esi
         inc edi
         dec ecx
         jnz 2b
         3:
         pop edi
         pop esi
         ret"
    };
}

#[cfg(target_arch = "x86_64")]
#[allow(unused_macros)]
macro_rules! strlen_asm {
    () => {
        "mov rax, rcx
         2:
         cmp byte ptr [rax], 0
         je 3f
         inc rax
         jmp 2b
         3:
         sub rax, rcx
         ret"
    };
}

#[cfg(target_arch = "x86_64")]
#[allow(unused_macros)]
macro_rules! wcslen_asm {
    () => {
        "mov rax, rcx
         2:
         cmp word ptr [rax], 0
         je 3f
         add rax, 2
         jmp 2b
         3:
         sub rax, rcx
         shr rax, 1
         ret"
    };
}

#[cfg(target_arch = "x86")]
#[allow(unused_macros)]
macro_rules! strlen_asm {
    () => {
        "mov ecx, [esp + 4]
         mov eax, ecx
         2:
         cmp byte ptr [eax], 0
         je 3f
         inc eax
         jmp 2b
         3:
         sub eax, ecx
         ret"
    };
}

#[cfg(target_arch = "x86")]
#[allow(unused_macros)]
macro_rules! wcslen_asm {
    () => {
        "mov ecx, [esp + 4]
         mov eax, ecx
         2:
         cmp word ptr [eax], 0
         je 3f
         add eax, 2
         jmp 2b
         3:
         sub eax, ecx
         shr eax, 1
         ret"
    };
}

/// The assembler name of a C symbol: x86 Windows prefixes an underscore.
#[cfg(target_arch = "x86_64")]
#[allow(unused_macros)]
macro_rules! c_symbol {
    ($name:literal) => {
        $name
    };
}
#[cfg(target_arch = "x86")]
#[allow(unused_macros)]
macro_rules! c_symbol {
    ($name:literal) => {
        concat!("_", $name)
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
        pub unsafe extern "C" fn memcpy(dst: *mut core::ffi::c_void, src: *const core::ffi::c_void, n: usize) -> *mut core::ffi::c_void {
            core::arch::naked_asm!(memcpy_asm!())
        }
        /// # Safety
        /// `dst` and `src` must be valid for `n` bytes; they may overlap.
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn memmove(dst: *mut core::ffi::c_void, src: *const core::ffi::c_void, n: usize) -> *mut core::ffi::c_void {
            core::arch::naked_asm!(memmove_asm!())
        }
        /// # Safety
        /// `dst` must be valid for `n` bytes.
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn memset(dst: *mut core::ffi::c_void, c: i32, n: usize) -> *mut core::ffi::c_void {
            core::arch::naked_asm!(memset_asm!())
        }
        /// # Safety
        /// `a` and `b` must be valid for `n` bytes.
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub unsafe extern "C" fn memcmp(a: *const core::ffi::c_void, b: *const core::ffi::c_void, n: usize) -> i32 {
            core::arch::naked_asm!(memcmp_asm!())
        }
    };
}

/// Define the four functions, strlen and wcslen without exporting them.
#[allow(unused_macros)]
macro_rules! mem_private {
    () => {
        core::arch::global_asm!(concat!(".globl ", c_symbol!("memcpy"), "\n", c_symbol!("memcpy"), ":\n", memcpy_asm!()));
        core::arch::global_asm!(concat!(".globl ", c_symbol!("memmove"), "\n", c_symbol!("memmove"), ":\n", memmove_asm!()));
        core::arch::global_asm!(concat!(".globl ", c_symbol!("memset"), "\n", c_symbol!("memset"), ":\n", memset_asm!()));
        core::arch::global_asm!(concat!(".globl ", c_symbol!("memcmp"), "\n", c_symbol!("memcmp"), ":\n", memcmp_asm!()));
        core::arch::global_asm!(concat!(".globl ", c_symbol!("strlen"), "\n", c_symbol!("strlen"), ":\n", strlen_asm!()));
        core::arch::global_asm!(concat!(".globl ", c_symbol!("wcslen"), "\n", c_symbol!("wcslen"), ":\n", wcslen_asm!()));
    };
}
