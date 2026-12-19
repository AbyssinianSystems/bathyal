// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux userspace backend for the platform trait.
//!
//! Guest system calls arrive through Syscall User Dispatch (Linux 5.11+). While guest
//! code runs, the dispatch selector byte is set to BLOCK, so every `syscall` instruction
//! outside the allowed region raises SIGSYS. The SIGSYS handler flips the selector to
//! ALLOW, lets the NT personality answer the call, writes the NTSTATUS into `rax`, flips
//! the selector back to BLOCK and returns.
//!
//! Returning from a signal is itself a system call (`rt_sigreturn`), and it happens
//! after the selector is back to BLOCK. So the handler is installed with our own signal
//! restorer, `bathyal_sigreturn`, and that restorer is the one region Syscall User
//! Dispatch always allows.
//!
//! Processor faults in guest code (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP) go to
//! the same handler object, also with the selector switched to ALLOW first.
//!
//! Milestone 1 has one guest thread, so the selector and handler are process globals.
//! M2 (threads) makes them per thread.

use core::arch::{asm, global_asm};
use core::fmt;
use core::ptr;
use core::sync::atomic::{AtomicU8, Ordering};
use std::io::Write;

use platform::{
    Access, Error, FaultKind, GuestContext, GuestEntry, GuestFault, GuestHandler, Platform, Protection, Result, StdStream, SyscallFrame,
};

const PR_SET_SYSCALL_USER_DISPATCH: libc::c_int = 59;
const PR_SYS_DISPATCH_ON: libc::c_ulong = 1;
const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;
const ARCH_SET_GS: libc::c_int = 0x1001;
const SA_RESTORER: u64 = 0x0400_0000;
const SIGNAL_STACK_SIZE: usize = 256 * 1024;

/// Syscall User Dispatch selector byte. The kernel reads it on every system call.
static SELECTOR: AtomicU8 = AtomicU8::new(SYSCALL_DISPATCH_FILTER_ALLOW);

/// The guest system call handler. Written once in `run_guest` before the guest starts,
/// then used only from the SIGSYS handler on the guest thread.
static mut HANDLER: Option<&'static mut dyn GuestHandler> = None;

// The signal restorer: the only code outside the guest that may issue a system call
// while the selector says BLOCK. The allowed region spans start to end, including the
// byte after `syscall`, which is the address the kernel checks.
global_asm!(
    ".pushsection .text.bathyal_sigreturn,\"ax\",@progbits",
    ".p2align 4",
    ".globl bathyal_sigreturn",
    "bathyal_sigreturn:",
    "mov eax, 15", // __NR_rt_sigreturn
    "syscall",
    "ud2",
    ".globl bathyal_sigreturn_end",
    "bathyal_sigreturn_end:",
    ".popsection",
);

extern "C" {
    static bathyal_sigreturn: u8;
    static bathyal_sigreturn_end: u8;
}

/// The `struct sigaction` the kernel's `rt_sigaction` takes, which differs from glibc's.
#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

/// Where each `GuestContext::gpr` register lives in `gregs`.
const GPR: [libc::c_int; 16] = [
    libc::REG_RAX, libc::REG_RCX, libc::REG_RDX, libc::REG_RBX, libc::REG_RSP, libc::REG_RBP, libc::REG_RSI, libc::REG_RDI,
    libc::REG_R8, libc::REG_R9, libc::REG_R10, libc::REG_R11, libc::REG_R12, libc::REG_R13, libc::REG_R14, libc::REG_R15,
];

fn read_context(uc: &libc::ucontext_t) -> GuestContext {
    let g = &uc.uc_mcontext.gregs;
    let mut c = GuestContext::default();
    for (slot, &reg) in c.gpr.iter_mut().zip(GPR.iter()) {
        *slot = g[reg as usize] as u64;
    }
    c.rip = g[libc::REG_RIP as usize] as u64;
    c.rflags = g[libc::REG_EFL as usize] as u64;
    if !uc.uc_mcontext.fpregs.is_null() {
        // SAFETY: the kernel's FPU state starts with the 512-byte FXSAVE image.
        unsafe { ptr::copy_nonoverlapping(uc.uc_mcontext.fpregs.cast::<u8>(), c.fxsave.as_mut_ptr(), 512) };
    }
    c
}

fn write_context(uc: &mut libc::ucontext_t, c: &GuestContext) {
    let g = &mut uc.uc_mcontext.gregs;
    for (&value, &reg) in c.gpr.iter().zip(GPR.iter()) {
        g[reg as usize] = value as libc::greg_t;
    }
    g[libc::REG_RIP as usize] = c.rip as libc::greg_t;
    // Only the flags user mode may change: CF PF AF ZF SF TF DF OF, and AC, ID.
    const USER_FLAGS: u64 = 0x0024_0dd5;
    let old = g[libc::REG_EFL as usize] as u64;
    g[libc::REG_EFL as usize] = ((old & !USER_FLAGS) | (c.rflags & USER_FLAGS)) as libc::greg_t;
    if !uc.uc_mcontext.fpregs.is_null() {
        // SAFETY: as in read_context. MXCSR reserved bits are cleared so sigreturn
        // does not reject the state.
        unsafe {
            ptr::copy_nonoverlapping(c.fxsave.as_ptr(), uc.uc_mcontext.fpregs.cast::<u8>(), 512);
            (*uc.uc_mcontext.fpregs).mxcsr &= 0xffff;
        }
    }
}

/// A guest system call as found in the SIGSYS signal context.
struct Frame<'a> {
    uc: &'a mut libc::ucontext_t,
    /// Set when the handler replaced the whole register state.
    resumed: bool,
}

impl SyscallFrame for Frame<'_> {
    fn context(&self) -> GuestContext {
        read_context(self.uc)
    }

    fn set_context(&mut self, context: &GuestContext) {
        write_context(self.uc, context);
        self.resumed = true;
    }

    fn number(&self) -> u32 {
        self.uc.uc_mcontext.gregs[libc::REG_RAX as usize] as u32
    }

    fn arg(&self, index: usize) -> u64 {
        match index {
            0 => self.uc.uc_mcontext.gregs[libc::REG_R10 as usize] as u64,
            1 => self.uc.uc_mcontext.gregs[libc::REG_RDX as usize] as u64,
            2 => self.uc.uc_mcontext.gregs[libc::REG_R8 as usize] as u64,
            3 => self.uc.uc_mcontext.gregs[libc::REG_R9 as usize] as u64,
            _ => {
                // At the `syscall` in an ntdll stub, [rsp] is the stub's return address
                // and [rsp+8..0x28] is the caller's shadow space; argument 4 follows.
                let rsp = self.uc.uc_mcontext.gregs[libc::REG_RSP as usize] as u64;
                let addr = rsp + 0x28 + 8 * (index as u64 - 4);
                // SAFETY: the guest stack is mapped; a bad guest rsp faults here, which
                // M2 turns into a guest exception.
                unsafe { ptr::read_unaligned(addr as *const u64) }
            }
        }
    }
}

unsafe extern "C" fn on_sigsys(_sig: libc::c_int, _info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // Nothing above this line may make a system call.
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);

    // SAFETY: the kernel passes a valid ucontext_t to an SA_SIGINFO handler.
    let uc = unsafe { &mut *(context as *mut libc::ucontext_t) };
    let mut frame = Frame { uc, resumed: false };
    // SAFETY: HANDLER is set before the guest starts and only used on this thread.
    let status = match unsafe { (*ptr::addr_of_mut!(HANDLER)).as_deref_mut() } {
        Some(handler) => handler.syscall(&mut frame),
        None => {
            let _ = writeln!(std::io::stderr(), "bathyal: SIGSYS with no handler");
            unsafe { libc::_exit(127) }
        }
    };
    if !frame.resumed {
        frame.uc.uc_mcontext.gregs[libc::REG_RAX as usize] = status as libc::greg_t;
    }

    // Nothing below this line may make a system call: return goes to bathyal_sigreturn.
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::SeqCst);
}

/// `si_code` for an integer divide by zero (Linux uapi asm-generic/siginfo.h).
const FPE_INTDIV: libc::c_int = 1;

/// Signals that mean the guest hit a processor fault.
const FAULT_SIGNALS: [libc::c_int; 5] = [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP];

/// Install `handler` for `signal` with Bathyal's restorer on the alternate stack.
fn install_handler(signal: libc::c_int, handler: usize) -> Result<()> {
    // glibc's sigaction() always installs glibc's own restorer, so call the kernel
    // directly to install ours.
    let action = KernelSigaction {
        handler,
        flags: (libc::SA_SIGINFO | libc::SA_ONSTACK) as u64 | SA_RESTORER,
        restorer: ptr::addr_of!(bathyal_sigreturn) as usize,
        mask: !0,
    };
    // SAFETY: action is a valid kernel sigaction; the mask is 8 bytes.
    let rc = unsafe { libc::syscall(libc::SYS_rt_sigaction, signal, &action as *const KernelSigaction, ptr::null_mut::<KernelSigaction>(), 8usize) };
    if rc != 0 {
        return Err(last_error());
    }
    Ok(())
}

unsafe extern "C" fn on_fault(sig: libc::c_int, info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // Nothing above this line may make a system call.
    let previous = SELECTOR.swap(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
    if previous != SYSCALL_DISPATCH_FILTER_BLOCK {
        // A fault in Bathyal itself: restore the default action and return, so the
        // faulting instruction runs again and the process dies as usual.
        // SAFETY: plain signal call.
        unsafe { libc::signal(sig, libc::SIG_DFL) };
        return;
    }
    // SAFETY: the kernel passes valid siginfo and ucontext to an SA_SIGINFO handler.
    let (info, uc) = unsafe { (&*info, &mut *(context as *mut libc::ucontext_t)) };
    let kind = match sig {
        libc::SIGSEGV | libc::SIGBUS => FaultKind::AccessViolation,
        libc::SIGILL => FaultKind::IllegalInstruction,
        libc::SIGFPE if info.si_code == FPE_INTDIV => FaultKind::IntegerDivideByZero,
        libc::SIGTRAP => FaultKind::Breakpoint,
        other => FaultKind::Other(other),
    };
    let fault = GuestFault {
        kind,
        pc: uc.uc_mcontext.gregs[libc::REG_RIP as usize] as u64,
        // SAFETY: si_addr is valid for these signals.
        address: unsafe { info.si_addr() } as u64,
        // The page fault error code: bit 1 is a write, bit 4 an instruction fetch.
        access: match uc.uc_mcontext.gregs[libc::REG_ERR as usize] {
            e if e & 0x10 != 0 => Access::Execute,
            e if e & 0x2 != 0 => Access::Write,
            _ => Access::Read,
        },
    };
    let mut context = read_context(uc);
    // SAFETY: HANDLER is set before the guest starts and only used on this thread.
    match unsafe { (*ptr::addr_of_mut!(HANDLER)).as_deref_mut() } {
        Some(handler) => handler.fault(&fault, &mut context),
        None => unsafe { libc::_exit(127) },
    }
    write_context(uc, &context);

    // Nothing below this line may make a system call: return goes to bathyal_sigreturn.
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::SeqCst);
}

fn last_error() -> Error {
    Error { code: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1) }
}

fn prot_bits(prot: Protection) -> libc::c_int {
    match prot {
        Protection::NoAccess => libc::PROT_NONE,
        Protection::ReadOnly => libc::PROT_READ,
        Protection::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
        Protection::ReadExecute => libc::PROT_READ | libc::PROT_EXEC,
        Protection::ReadWriteExecute => libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
    }
}

fn fd(stream: StdStream) -> libc::c_int {
    match stream {
        StdStream::Input => 0,
        StdStream::Output => 1,
        StdStream::Error => 2,
    }
}

/// The Linux backend.
#[derive(Default)]
pub struct LinuxPlatform {
    /// Where to record the full 32-bit Windows exit code. A Linux exit status keeps
    /// only the low 8 bits.
    exit_code_file: Option<std::fs::File>,
}

impl LinuxPlatform {
    /// Record each exit code, in decimal, to `file` before exiting.
    pub fn with_exit_code_file(file: std::fs::File) -> Self {
        Self { exit_code_file: Some(file) }
    }

    fn install_sigsys(&self) -> Result<()> {
        // Alternate signal stack, so the handler never runs on the guest stack.
        let stack = self.map(None, SIGNAL_STACK_SIZE, Protection::ReadWrite)?;
        let ss = libc::stack_t { ss_sp: stack.cast(), ss_flags: 0, ss_size: SIGNAL_STACK_SIZE };
        // SAFETY: ss describes memory we just mapped.
        if unsafe { libc::sigaltstack(&ss, ptr::null_mut()) } != 0 {
            return Err(last_error());
        }

        install_handler(libc::SIGSYS, on_sigsys as usize)?;
        // Guest faults must reach Bathyal with the selector switched to ALLOW, or the
        // handler's own system calls would trap. This replaces Rust's stack-overflow
        // handler; a fault in Bathyal itself still ends the process.
        for signal in FAULT_SIGNALS {
            install_handler(signal, on_fault as usize)?;
        }
        Ok(())
    }

    fn enable_dispatch(&self) -> Result<()> {
        let start = ptr::addr_of!(bathyal_sigreturn) as libc::c_ulong;
        let end = ptr::addr_of!(bathyal_sigreturn_end) as libc::c_ulong;
        // SAFETY: SELECTOR is a static byte that outlives the process.
        let rc = unsafe { libc::prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, start, end - start, SELECTOR.as_ptr()) };
        if rc != 0 {
            return Err(last_error());
        }
        Ok(())
    }
}

impl Platform for LinuxPlatform {
    fn page_size(&self) -> usize {
        // SAFETY: sysconf has no preconditions.
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
    }

    fn map(&self, at: Option<usize>, len: usize, prot: Protection) -> Result<*mut u8> {
        let mut flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        if at.is_some() {
            flags |= libc::MAP_FIXED_NOREPLACE;
        }
        let hint = at.unwrap_or(0) as *mut libc::c_void;
        // SAFETY: anonymous mapping; MAP_FIXED_NOREPLACE never replaces existing mappings.
        let p = unsafe { libc::mmap(hint, len, prot_bits(prot), flags, -1, 0) };
        if p == libc::MAP_FAILED {
            return Err(last_error());
        }
        if let Some(addr) = at {
            if p as usize != addr {
                // Kernels before 4.17 treat MAP_FIXED_NOREPLACE as a hint.
                // SAFETY: p was just mapped with length len.
                unsafe { libc::munmap(p, len) };
                return Err(Error { code: libc::EEXIST });
            }
        }
        Ok(p.cast())
    }

    fn protect(&self, addr: *mut u8, len: usize, prot: Protection) -> Result<()> {
        // SAFETY: the caller passes a range it mapped.
        if unsafe { libc::mprotect(addr.cast(), len, prot_bits(prot)) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn unmap(&self, addr: *mut u8, len: usize) -> Result<()> {
        // SAFETY: the caller passes a range it mapped.
        if unsafe { libc::munmap(addr.cast(), len) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn decommit(&self, addr: *mut u8, len: usize) -> Result<()> {
        // Replace the range with fresh inaccessible anonymous pages: the old pages are
        // freed, and later access after mprotect sees zeroes.
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;
        // SAFETY: the caller passes a range it mapped; MAP_FIXED replaces only it.
        let p = unsafe { libc::mmap(addr.cast(), len, libc::PROT_NONE, flags, -1, 0) };
        if p == libc::MAP_FAILED {
            return Err(last_error());
        }
        Ok(())
    }

    fn std_is_console(&self, stream: StdStream) -> bool {
        // SAFETY: isatty has no preconditions.
        unsafe { libc::isatty(fd(stream)) == 1 }
    }

    fn write_std(&self, stream: StdStream, bytes: &[u8]) -> Result<usize> {
        let mut done = 0;
        while done < bytes.len() {
            // SAFETY: the slice is valid for reads.
            let n = unsafe { libc::write(fd(stream), bytes[done..].as_ptr().cast(), bytes.len() - done) };
            if n < 0 {
                let e = last_error();
                if e.code == libc::EINTR {
                    continue;
                }
                return if done > 0 { Ok(done) } else { Err(e) };
            }
            done += n as usize;
        }
        Ok(done)
    }

    fn log(&self, args: fmt::Arguments<'_>) {
        let _ = writeln!(std::io::stderr(), "bathyal: {args}");
    }

    fn exit(&self, code: u32) -> ! {
        if let Some(file) = &self.exit_code_file {
            if let Err(e) = (&*file).write_all(format!("{code}\n").as_bytes()) {
                self.log(format_args!("cannot record exit code {code}: {e}"));
            }
        }
        // Linux keeps only the low 8 bits of an exit status.
        // SAFETY: _exit has no preconditions.
        unsafe { libc::_exit(code as libc::c_int) }
    }

    fn run_guest(&self, entry: GuestEntry, handler: &'static mut dyn GuestHandler) -> ! {
        // SAFETY: the guest has not started, so nothing else reads HANDLER yet.
        unsafe { *ptr::addr_of_mut!(HANDLER) = Some(handler) };

        if let Err(e) = self.install_sigsys() {
            self.log(format_args!("cannot install SIGSYS handler: {e}"));
            self.exit(127);
        }
        if let Err(e) = self.enable_dispatch() {
            self.log(format_args!("Syscall User Dispatch unavailable (needs Linux 5.11+): {e}"));
            self.exit(127);
        }
        // glibc uses FS for its thread pointer, so GS is free for the guest TEB.
        // SAFETY: setting GS base affects only GS-relative accesses, which host code
        // does not make.
        if unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SET_GS, entry.teb) } != 0 {
            self.log(format_args!("arch_prctl(ARCH_SET_GS) failed: {}", last_error()));
            self.exit(127);
        }

        SELECTOR.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::SeqCst);
        // From here every system call traps. Switch to the guest stack and jump.
        // SAFETY: the NT personality built a valid stack, TEB and entry point.
        unsafe {
            asm!(
                "mov rsp, rax",
                "xor ebp, ebp",
                "jmp rdx",
                in("rax") entry.stack_pointer,
                in("rdx") entry.entry,
                in("rcx") entry.arg0,
                options(noreturn),
            )
        }
    }
}
