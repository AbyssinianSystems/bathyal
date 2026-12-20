// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Runtime pieces every Bathyal guest DLL needs, included by each crate with
//! `#[path = "../../rt.rs"] mod rt;`. Symbols defined in assembly stay out of the
//! export table (rustc exports every #[no_mangle] function).

// DLL entry point: return TRUE. Bathyal's guest DLLs need no initialization. On
// x86 it is stdcall with three arguments, so it pops 12 bytes and its symbol is
// decorated.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl DllMainCRTStartup", "DllMainCRTStartup:", "mov eax, 1", "ret");
#[cfg(target_arch = "x86")]
core::arch::global_asm!(".globl \"_DllMainCRTStartup@12\"", "\"_DllMainCRTStartup@12\":", "mov eax, 1", "ret 12");

// Guest DLLs never unwind (panic = "abort"), but precompiled core still references the
// unwinding personality routine. It is never called; trap if it ever is.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl rust_eh_personality", "rust_eh_personality:", "ud2");
#[cfg(target_arch = "x86")]
core::arch::global_asm!(".globl _rust_eh_personality", "_rust_eh_personality:", "ud2");

// Rust's i686 startup object (rsbegin.o) registers its DWARF unwind tables through
// libgcc's __register_frame_info, which would link libgcc's unwinder and its
// kernel32 imports into every DLL. Guest DLLs never unwind: these do nothing.
#[cfg(target_arch = "x86")]
core::arch::global_asm!(
    ".globl ___register_frame_info",
    "___register_frame_info:",
    "ret",
    ".globl ___deregister_frame_info",
    "___deregister_frame_info:",
    "xor eax, eax",
    "ret",
);

/// The calling thread's TEB, through NT_TIB.Self as Windows code finds it: GS on
/// x64 (gs:[0x30]), FS on x86 (fs:[0x18]).
#[allow(dead_code)]
#[inline(always)]
pub fn teb() -> usize {
    let teb: usize;
    // SAFETY: Bathyal points the segment base at the TEB before guest code runs.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly, preserves_flags))
    };
    // SAFETY: as above.
    #[cfg(target_arch = "x86")]
    unsafe {
        core::arch::asm!("mov {}, fs:[0x18]", out(reg) teb, options(nostack, readonly, preserves_flags))
    };
    teb
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // No unwinding in guest DLLs: stop at an invalid instruction.
    // SAFETY: ud2 only raises an invalid-opcode fault.
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}
