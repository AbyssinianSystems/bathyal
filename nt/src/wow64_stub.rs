// SPDX-License-Identifier: GPL-3.0-or-later
//! The 64-bit stubs a 32-bit process's ntdll far-calls: one for system calls
//! (ADR-011, `docs/wow64.md`), one for clock reads (ADR-021).
//!
//! Original. The i686 ntdll widens a call's arguments to 64 bits on its own stack,
//! puts the call number in eax and the arguments' address in edx, and far-calls this
//! stub through CS 0x33. The stub, now in 64-bit mode, moves the arguments into the
//! Windows x64 system call registers and stack slots, runs `syscall` exactly as a
//! 64-bit ntdll stub does, and far-returns to the caller in compatibility mode. So
//! every NT call reaches nt the same way, whatever the guest's bitness: Syscall User
//! Dispatch traps the `syscall` on Linux, and Bathyal's own kernel takes it directly.
//!
//! The clock stub calls the platform's 64-bit clock function instead, with no system
//! call.
//!
//! The stubs are copied into a page of their own below 4 GB (a far pointer has a 32-bit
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
    ".popsection",
    frame = const 0x28 + 8 * (MAX_ARGS - 4),
);

// Entered by a 32-bit far call like the stub above: eax is the clock number, edx the
// address of a u64 holding the clock function's address. r12 keeps the caller's stack
// pointer across the call; the Windows x64 convention preserves it, and 32-bit code
// cannot see it. The result goes back in edx:eax, as x86 returns 64-bit integers.
global_asm!(
    ".pushsection .text.bathyal_wow64_syscall,\"ax\",@progbits",
    ".globl bathyal_wow64_clock",
    "bathyal_wow64_clock:",
    "mov esp, esp",
    "mov edx, edx",
    "mov r12, rsp",
    "and rsp, -16",
    "sub rsp, 32",
    "mov ecx, eax",
    "call [rdx]",
    "mov rsp, r12",
    "mov rdx, rax",
    "shr rdx, 32",
    "retf",
    ".globl bathyal_wow64_clock_end",
    "bathyal_wow64_clock_end:",
    ".popsection",
);

/// Where a 32-bit process finds each stub.
pub struct Stubs {
    pub syscall: u64,
    pub clock: u64,
}

extern "C" {
    static bathyal_wow64_clock: u8;
    static bathyal_wow64_clock_end: u8;
    static bathyal_wow64_syscall: u8;
}

/// Both stubs' bytes, as assembled into Bathyal itself (never run from there).
fn code() -> &'static [u8] {
    // SAFETY: the symbols bound the stubs, assembled in this order into one section of
    // this binary's text.
    unsafe {
        let start = &raw const bathyal_wow64_syscall;
        let end = &raw const bathyal_wow64_clock_end;
        core::slice::from_raw_parts(start, end as usize - start as usize)
    }
}

/// Offset of the clock stub in `code`.
fn clock_offset() -> usize {
    (&raw const bathyal_wow64_clock) as usize - (&raw const bathyal_wow64_syscall) as usize
}

/// Map a copy of the stubs below `limit` (at most 4 GB) and return their addresses.
pub fn map<P: Platform>(platform: &P, limit: usize) -> Result<Stubs, platform::Error> {
    let code = code();
    let page = platform.page_size();
    let at = platform.map_below(limit, page, Protection::ReadWrite)?;
    // SAFETY: a fresh page-sized mapping; the stubs are far smaller than a page.
    unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), at, code.len()) };
    platform.protect(at, page, Protection::ReadExecute)?;
    Ok(Stubs { syscall: at as u64, clock: (at as usize + clock_offset()) as u64 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_ends_with_syscall_and_a_32_bit_far_return() {
        let code = &code()[..clock_offset()];
        // add rsp, imm8 (0x48 0x83 0xc4 0x68), then retf (0xcb, no REX.W).
        assert_eq!(code.last(), Some(&0xcb));
        let syscall = code.windows(2).position(|w| w == [0x0f, 0x05]).expect("syscall in the stub");
        assert_eq!(&code[syscall + 2..], &[0x48, 0x83, 0xc4, 0x68, 0xcb]);
        assert!(code.len() < 256);
    }

    #[test]
    fn clock_stub_makes_no_system_call_and_returns_far() {
        let clock = &code()[clock_offset()..];
        assert_eq!(clock.last(), Some(&0xcb));
        assert!(!clock.windows(2).any(|w| w == [0x0f, 0x05]));
        assert!(code().len() < 256);
    }
}
