// SPDX-License-Identifier: GPL-3.0-or-later
//! Runtime pieces every Bathyal guest DLL needs, included by each crate with
//! `#[path = "../../rt.rs"] mod rt;`. Symbols defined in assembly stay out of the
//! export table (rustc exports every #[no_mangle] function).

// DLL entry point: return TRUE. Bathyal's guest DLLs need no initialization.
core::arch::global_asm!(".globl DllMainCRTStartup", "DllMainCRTStartup:", "mov eax, 1", "ret");

// Guest DLLs never unwind (panic = "abort"), but precompiled core still references the
// unwinding personality routine. It is never called; trap if it ever is.
core::arch::global_asm!(".globl rust_eh_personality", "rust_eh_personality:", "ud2");

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // No unwinding in guest DLLs: stop at an invalid instruction.
    // SAFETY: ud2 only raises an invalid-opcode fault.
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}
