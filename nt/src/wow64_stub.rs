// SPDX-License-Identifier: GPL-3.0-or-later
//! The 64-bit system call stub a 32-bit process's ntdll far-calls (ADR-011,
//! `docs/wow64.md`).
//!
//! Original. The i686 ntdll widens a call's arguments to 64 bits on its own stack,
//! puts the call number in eax and the arguments' address in edx, and far-calls this
//! stub through CS 0x33. The stub, now in 64-bit mode, moves the arguments into the
//! Windows x64 system call registers and stack slots, runs `syscall` exactly as a
//! 64-bit ntdll stub does, and far-returns to the caller in compatibility mode. So
//! every NT call reaches nt the same way, whatever the guest's bitness: Syscall User
//! Dispatch traps the `syscall` on Linux, and Bathyal's own kernel takes it directly.
//!
//! The stub is copied into a page of its own below 4 GB (a far pointer has a 32-bit
//! offset), mapped read-execute and kept out of the process's address-space table,
//! so the guest can neither free nor reprotect it.

use core::arch::global_asm;

use platform::{Platform, Protection};

/// Arguments the stub copies from the 32-bit ntdll's array: wow64.rs's MAX_ARGS.
pub const MAX_ARGS: usize = 12;

// Entered by a 32-bit far call: [esp] is the return eip, [esp + 4] the caller's CS,
// edx the address of MAX_ARGS widened arguments. The upper halves of rsp and rdx are
// undefined after compatibility mode, so both are zero-extended first. At the
// `syscall`, [rsp] stands where a 64-bit stub's return address would be, the 32
// bytes of shadow space follow, and arguments 4 onward start at rsp + 0x28. rcx and
// r11 are clobbered by `syscall` itself; the 32-bit caller cannot see r8 to r11 and
// is told ecx and edx do not survive. `retf` in 64-bit mode pops a 32-bit eip and CS.
global_asm!(
    ".pushsection .text.bathyal_wow64_syscall,\"ax\",@progbits",
    ".globl bathyal_wow64_syscall",
    "bathyal_wow64_syscall:",
    "mov esp, esp",
    "mov r11d, edx",
    "sub rsp, {frame}",
    ".irp i, 0, 1, 2, 3, 4, 5, 6, 7",
    "mov r10, [r11 + 32 + 8 * \\i]",
    "mov [rsp + 0x28 + 8 * \\i], r10",
    ".endr",
    "mov r10, [r11]",
    "mov rdx, [r11 + 8]",
    "mov r8, [r11 + 16]",
    "mov r9, [r11 + 24]",
    "syscall",
    "add rsp, {frame}",
    "retf",
    ".globl bathyal_wow64_syscall_end",
    "bathyal_wow64_syscall_end:",
    ".popsection",
    frame = const 0x28 + 8 * (MAX_ARGS - 4),
);

extern "C" {
    static bathyal_wow64_syscall: u8;
    static bathyal_wow64_syscall_end: u8;
}

/// The stub's bytes, as assembled into Bathyal itself (never run from there).
fn code() -> &'static [u8] {
    // SAFETY: both symbols bound the stub in this binary's text, start first.
    unsafe {
        let start = &raw const bathyal_wow64_syscall;
        let end = &raw const bathyal_wow64_syscall_end;
        core::slice::from_raw_parts(start, end as usize - start as usize)
    }
}

/// Map a copy of the stub below `limit` (at most 4 GB) and return its address.
pub fn map<P: Platform>(platform: &P, limit: usize) -> Result<u64, platform::Error> {
    let code = code();
    let page = platform.page_size();
    let at = platform.map_below(limit, page, Protection::ReadWrite)?;
    // SAFETY: a fresh page-sized mapping; the stub is far smaller than a page.
    unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), at, code.len()) };
    platform.protect(at, page, Protection::ReadExecute)?;
    Ok(at as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_ends_with_syscall_and_a_32_bit_far_return() {
        let code = code();
        // add rsp, imm8 (0x48 0x83 0xc4 0x68), then retf (0xcb, no REX.W).
        assert_eq!(code.last(), Some(&0xcb));
        let syscall = code.windows(2).position(|w| w == [0x0f, 0x05]).expect("syscall in the stub");
        assert_eq!(&code[syscall + 2..], &[0x48, 0x83, 0xc4, 0x68, 0xcb]);
        assert!(code.len() < 256);
    }
}
