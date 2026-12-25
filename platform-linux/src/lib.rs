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
//! Each guest thread is a host thread with its own selector byte, signal stack and
//! GS base. Guest threads enter through `bathyal_enter_guest`, which saves the host
//! stack pointer; a guest thread ends when the SIGSYS handler returns into
//! `bathyal_guest_exited` on that saved stack, so the host thread finishes normally.
//!
//! A 32-bit guest thread (WoW64, `docs/wow64.md`) runs in compatibility mode (code
//! selector 0x23) with FS based at its 32-bit TEB. Its ntdll far-calls a 64-bit stub
//! that runs `syscall` (ADR-011), so its calls arrive as 64-bit ones, from code
//! running under CS 0x33 but still with the guest's FS base. glibc keeps its thread
//! pointer in FS, so every signal enters through a trampoline: if the FS base is not
//! the host's (kept at the base of the thread's signal stack), it saves the guest's
//! and loads the host's, and restores the guest's before returning to the guest.
//! This needs the FSGSBASE instructions (Linux 5.9+ on a CPU that has them).

mod clock;
mod time_zone;

use core::arch::global_asm;
use core::cell::Cell;
use core::fmt;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::io::Write;
use std::sync::OnceLock;

use platform::{
    Access, CpuTimes, DirEntry, Error, ErrorKind, FaultKind, FileInfo, FileTarget, FileTimes, HostFile, GuestContext, GuestEntry, GuestFault, GuestHandler, Platform, PointerEvent, Protection, Result, StdStream, StreamKind, SyscallFrame, TimeZone,
};

mod wayland;
use wayland::Wayland;

const PR_SET_SYSCALL_USER_DISPATCH: libc::c_int = 59;
const PR_SYS_DISPATCH_ON: libc::c_ulong = 1;
const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;
const ARCH_SET_GS: libc::c_int = 0x1001;
const ARCH_GET_FS: libc::c_int = 0x1003;
/// Linux's x86-64 user segment selectors: 32-bit code, and data (flat, base 0).
const USER32_CS: u64 = 0x23;
const USER_CS: u64 = 0x33;
/// `AT_HWCAP2` bit for user-mode FSGSBASE (Linux uapi asm/hwcap2.h).
const HWCAP2_FSGSBASE: libc::c_ulong = 1 << 1;
/// Offset in `ucontext_t` of the saved instruction pointer.
const RIP_OFFSET: usize =
    core::mem::offset_of!(libc::ucontext_t, uc_mcontext) + core::mem::offset_of!(libc::mcontext_t, gregs) + 8 * libc::REG_RIP as usize;
const SA_RESTORER: u64 = 0x0400_0000;
const SIGNAL_STACK_SIZE: usize = 256 * 1024;
/// `IN_SYSCALL` outside a system call.
const NO_SYSCALL: u64 = u64::MAX;

thread_local! {
    /// This thread's Syscall User Dispatch selector byte. The kernel reads it on every
    /// system call the thread makes.
    static SELECTOR: AtomicU8 = const { AtomicU8::new(SYSCALL_DISPATCH_FILTER_ALLOW) };
    /// The host stack pointer `bathyal_enter_guest` saved, where the thread resumes
    /// when its guest thread ends.
    static HOST_RSP: Cell<u64> = const { Cell::new(0) };
    /// This thread's guest TEB.
    static TEB: Cell<u64> = const { Cell::new(0) };
    /// Whether this thread's guest code is 32-bit, so a replaced context resumes in
    /// compatibility mode.
    static WOW64: Cell<bool> = const { Cell::new(false) };
    /// The NT system call this thread is answering, or `NO_SYSCALL`: named in the
    /// report of a fault inside Bathyal.
    static IN_SYSCALL: Cell<u64> = const { Cell::new(NO_SYSCALL) };
}

fn set_selector(value: u8) {
    SELECTOR.with(|s| s.store(value, Ordering::SeqCst));
}

/// Every guest thread's system calls and faults go here. Set once by `run_guest`.
static HANDLER: OnceLock<&'static dyn GuestHandler> = OnceLock::new();

type ExitHook = Box<dyn Fn(u32) + Send + Sync>;

/// Called by every exit. One per process, like the exit itself, so it does not matter
/// which `LinuxPlatform` ends the process.
static EXIT_HOOK: OnceLock<ExitHook> = OnceLock::new();

/// Call `hook` with the full 32-bit Windows exit code just before the process ends, on
/// the thread that ends it. A Linux exit status keeps only the low 8 bits. Only the
/// first hook set is kept.
pub fn on_exit(hook: impl Fn(u32) + Send + Sync + 'static) {
    let _ = EXIT_HOOK.set(Box::new(hook));
}

fn handler() -> &'static dyn GuestHandler {
    match HANDLER.get() {
        Some(h) => *h,
        // SAFETY: plain exit.
        None => unsafe { libc::_exit(127) },
    }
}

// Enter a guest thread: bathyal_enter_guest(entry, stack, arg0, save, arg1) saves
// the callee-saved registers and the stack pointer in *save, then jumps to `entry`
// on `stack` with `arg0` in rcx and `arg1` in rdx (the Windows x64 arguments). When the guest thread
// ends, the SIGSYS handler resumes at bathyal_guest_exited with rsp = *save, which
// returns from bathyal_enter_guest.
global_asm!(
    ".globl bathyal_enter_guest",
    "bathyal_enter_guest:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rcx], rsp",
    "mov rcx, rdx",
    "mov rdx, r8",
    "mov rsp, rsi",
    "xor ebp, ebp",
    "jmp rdi",
    ".globl bathyal_guest_exited",
    "bathyal_guest_exited:",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
);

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

// Enter a 32-bit guest thread: bathyal_enter_guest32(entry, stack, teb32, save)
// saves the host state as bathyal_enter_guest does, loads DS, ES and FS with the flat
// user data selector (a null selector faults in compatibility mode), sets the FS base
// to the 32-bit TEB, and far-returns to `entry` in compatibility mode on `stack`. Its
// arguments are already on that stack. It ends the same way, at bathyal_guest_exited.
global_asm!(
    ".globl bathyal_enter_guest32",
    "bathyal_enter_guest32:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rcx], rsp",
    "mov eax, 0x2b",
    "mov ds, eax",
    "mov es, eax",
    "mov fs, eax",
    // No FS-relative access from here on: the FS base is the guest's.
    "wrfsbase rdx",
    "mov rsp, rsi",
    "xor ebp, ebp",
    "push 0x23",
    "push rdi",
    // retfq: pop RIP, then CS.
    ".byte 0x48, 0xcb",
);

// Signal trampolines: trampoline(sig, info, ucontext) calls the Rust handler between
// the FS swaps described in the module note. The host FS base is the first word of
// the signal stack, which is aligned to its size. A guest that runs with the host's
// FS base (every 64-bit guest) needs no swap.
macro_rules! signal_trampoline {
    ($name:literal, $handler:ident) => {
        global_asm!(
            concat!(".globl ", $name),
            concat!($name, ":"),
            "push rbx",
            "push r12",
            "sub rsp, 8",
            "xor r12d, r12d",
            "mov rbx, rdx",
            "rdfsbase rcx",
            "mov rax, rsp",
            "and rax, {mask}",
            "mov rax, [rax]",
            "cmp rcx, rax",
            "je 2f",
            "mov r12, rcx",
            "wrfsbase rax",
            "2:",
            "call {handler}",
            // Back to the guest's FS base, unless the guest thread ended and the
            // signal returns into the host.
            "test r12, r12",
            "jz 3f",
            "lea rax, [rip + {exited}]",
            "cmp [rbx + {rip}], rax",
            "je 3f",
            "wrfsbase r12",
            "3:",
            "add rsp, 8",
            "pop r12",
            "pop rbx",
            "ret",
            rip = const RIP_OFFSET,
            exited = sym bathyal_guest_exited,
            mask = const !(SIGNAL_STACK_SIZE - 1),
            handler = sym $handler,
        );
    };
}
signal_trampoline!("bathyal_sigsys_trampoline", on_sigsys);
signal_trampoline!("bathyal_fault_trampoline", on_fault);

extern "C" {
    static bathyal_sigreturn: u8;
    static bathyal_sigreturn_end: u8;
    fn bathyal_enter_guest(entry: u64, stack: u64, arg0: u64, save: *mut u64, arg1: u64);
    fn bathyal_enter_guest32(entry: u64, stack: u64, teb32: u64, save: *mut u64);
    fn bathyal_guest_exited();
    fn bathyal_sigsys_trampoline();
    fn bathyal_fault_trampoline();
}

/// Whether the interrupted code ran in compatibility mode: a 32-bit guest thread.
fn compat_mode(uc: &libc::ucontext_t) -> bool {
    uc.uc_mcontext.gregs[libc::REG_CSGSFS as usize] as u64 & 0xffff == USER32_CS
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
    /// Set when the guest thread ends.
    end: bool,
}

impl SyscallFrame for Frame<'_> {
    fn end_thread(&mut self) {
        self.end = true;
    }

    fn context(&self) -> GuestContext {
        read_context(self.uc)
    }

    fn set_context(&mut self, context: &GuestContext) {
        write_context(self.uc, context);
        if WOW64.with(Cell::get) {
            // The call came through the 64-bit stub; a 32-bit context resumes in
            // compatibility mode, where the trampoline restores the guest FS base.
            let g = &mut self.uc.uc_mcontext.gregs;
            let csgsfs = g[libc::REG_CSGSFS as usize] as u64;
            g[libc::REG_CSGSFS as usize] = ((csgsfs & !0xffff) | USER32_CS) as libc::greg_t;
        }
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
                // SAFETY: the guest stack is mapped. A bad guest rsp faults here, in
                // Bathyal, and ends the process (guest pointers are not validated).
                unsafe { ptr::read_unaligned(addr as *const u64) }
            }
        }
    }
}

unsafe extern "C" fn on_sigsys(_sig: libc::c_int, _info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // Nothing above this line may make a system call.
    set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);

    // SAFETY: the kernel passes a valid ucontext_t to an SA_SIGINFO handler.
    let uc = unsafe { &mut *(context as *mut libc::ucontext_t) };
    if clock::forward(uc) {
        set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
        return;
    }
    let mut frame = Frame { uc, resumed: false, end: false };
    IN_SYSCALL.with(|c| c.set(u64::from(frame.number())));
    let status = handler().syscall(&mut frame);
    IN_SYSCALL.with(|c| c.set(NO_SYSCALL));
    if frame.end {
        // Return into the host instead of the guest, with the selector left at ALLOW
        // and default floating point control state.
        let g = &mut frame.uc.uc_mcontext.gregs;
        g[libc::REG_RIP as usize] = bathyal_guest_exited as *const () as usize as libc::greg_t;
        g[libc::REG_RSP as usize] = HOST_RSP.with(Cell::get) as libc::greg_t;
        // Back to 64-bit mode, which also keeps the host FS base (see the trampoline).
        let csgsfs = g[libc::REG_CSGSFS as usize] as u64;
        g[libc::REG_CSGSFS as usize] = ((csgsfs & !0xffff) | USER_CS) as libc::greg_t;
        if !frame.uc.uc_mcontext.fpregs.is_null() {
            // SAFETY: the kernel's FPU state for this signal.
            unsafe {
                (*frame.uc.uc_mcontext.fpregs).cwd = 0x37f;
                (*frame.uc.uc_mcontext.fpregs).mxcsr = 0x1f80;
            }
        }
        return;
    }
    if !frame.resumed {
        frame.uc.uc_mcontext.gregs[libc::REG_RAX as usize] = status as libc::greg_t;
    }

    // Nothing below this line may make a system call: return goes to bathyal_sigreturn.
    set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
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
        // Block everything but the fault signals, so a fault inside a handler (a bad
        // guest pointer, say) reaches on_fault and is reported. With a fault signal
        // blocked, the kernel kills the process without running any handler.
        // SIGINT and SIGTERM also stay open: a guest blocked in a wait is inside the
        // SIGSYS handler, and with them blocked Ctrl+C or kill could not end it.
        mask: !FAULT_SIGNALS.iter().chain(&[libc::SIGINT, libc::SIGTERM]).fold(0u64, |m, &s| m | 1 << (s - 1)),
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
    let previous = SELECTOR.with(|s| s.swap(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst));
    if previous != SYSCALL_DISPATCH_FILTER_BLOCK {
        // A fault in Bathyal itself: report it, restore the default action and return,
        // so the faulting instruction runs again and the process dies as usual.
        // SAFETY: the kernel passes valid siginfo and ucontext to an SA_SIGINFO handler.
        let (info, uc) = unsafe { (&*info, &*(context as *const libc::ucontext_t)) };
        let mut line = LineBuf::default();
        // SAFETY: si_addr is valid for the fault signals.
        let address = unsafe { info.si_addr() } as u64;
        let rip = uc.uc_mcontext.gregs[libc::REG_RIP as usize] as u64;
        let report = host_fault_report(&mut line, sig, info.si_code, address, rip, IN_SYSCALL.with(Cell::get));
        // SAFETY: write(2) and signal(2) are async-signal-safe; the buffer is valid.
        unsafe {
            libc::write(2, report.as_ptr().cast(), report.len());
            libc::signal(sig, libc::SIG_DFL);
        }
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
        compat: compat_mode(uc),
    };
    let mut context = read_context(uc);
    handler().fault(&fault, &mut context);
    write_context(uc, &context);

    // Nothing below this line may make a system call: return goes to bathyal_sigreturn.
    set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
}

/// A whole guest copy or an error. process_vm_readv and writev stop at the first
/// bad page and report the bytes before it; a short copy is a bad pointer too.
fn guest_copy_result(rc: isize, len: usize) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    match rc {
        -1 => Err(last_error()),
        n if n as usize == len => Ok(()),
        _ => Err(errno_error(libc::EFAULT)),
    }
}

/// A fixed-size line buffer: formatting into it never allocates, so it is safe in a
/// signal handler that may have interrupted the allocator. Output past its end is cut.
struct LineBuf {
    bytes: [u8; 256],
    len: usize,
}

impl Default for LineBuf {
    fn default() -> Self {
        Self { bytes: [0; 256], len: 0 }
    }
}

impl fmt::Write for LineBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.bytes.len() - self.len);
        self.bytes[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// The one line Bathyal writes when it faults itself (#76).
fn host_fault_report(line: &mut LineBuf, sig: libc::c_int, code: libc::c_int, address: u64, rip: u64, syscall: u64) -> &[u8] {
    use fmt::Write as _;
    let _ = write!(line, "bathyal: fault inside Bathyal: signal {sig} code {code} address {address:#x} rip {rip:#x}");
    let _ = match syscall {
        NO_SYSCALL => writeln!(line, ", not in a system call"),
        n => writeln!(line, ", in system call {n:#x}"),
    };
    &line.bytes[..line.len]
}

fn last_error() -> Error {
    errno_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1))
}

fn errno_error(code: i32) -> Error {
    let kind = match code {
        libc::ENOENT => ErrorKind::NotFound,
        libc::EEXIST => ErrorKind::AlreadyExists,
        libc::ENOTDIR => ErrorKind::NotADirectory,
        libc::EISDIR => ErrorKind::IsADirectory,
        libc::ENOTEMPTY => ErrorKind::DirectoryNotEmpty,
        libc::EACCES | libc::EPERM => ErrorKind::PermissionDenied,
        _ => ErrorKind::Other,
    };
    Error::new(kind, code)
}

fn io_error(e: std::io::Error) -> Error {
    errno_error(e.raw_os_error().unwrap_or(-1))
}

/// A file is read-only to Windows programs when nobody may write to it.
const WRITE_BITS: libc::mode_t = 0o222;

/// Marks a read-only directory. Permissions cannot: without write permission Linux
/// refuses new files in it, and Windows does not.
const READ_ONLY_DIRECTORY: &std::ffi::CStr = c"user.bathyal.read_only";

/// Whether the directory open as `fd`, which may be O_PATH, carries the mark.
fn directory_is_read_only(fd: libc::c_int) -> bool {
    let path = std::ffi::CString::new(format!("/proc/self/fd/{fd}")).expect("no NUL");
    // SAFETY: valid C strings; a null buffer of size 0 asks only for the length.
    unsafe { libc::getxattr(path.as_ptr(), READ_ONLY_DIRECTORY.as_ptr(), core::ptr::null_mut(), 0) >= 0 }
}

fn file_times(fd: libc::c_int) -> Result<FileTimes> {
    use std::os::fd::FromRawFd;
    // SAFETY: the descriptor stays open; ManuallyDrop keeps File from closing it.
    let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    file.metadata().map(|m| info(&m).times).map_err(io_error)
}

fn set_times(fd: libc::c_int, accessed: Option<i64>, modified: Option<i64>) -> Result<()> {
    let time = |t: Option<i64>| match t {
        Some(ns) => libc::timespec { tv_sec: ns.div_euclid(1_000_000_000), tv_nsec: ns.rem_euclid(1_000_000_000) },
        None => libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
    };
    let times = [time(accessed), time(modified)];
    // SAFETY: an open descriptor and two valid times.
    if unsafe { libc::futimens(fd, times.as_ptr()) } != 0 {
        return Err(last_error());
    }
    Ok(())
}

fn info(m: &std::fs::Metadata) -> FileInfo {
    use std::os::unix::fs::MetadataExt;
    let ns = |t: std::io::Result<std::time::SystemTime>| match t {
        Ok(t) => match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
            Err(e) => i64::try_from(e.duration().as_nanos()).map_or(i64::MIN, |n| -n),
        },
        Err(_) => 0,
    };
    let modified = ns(m.modified());
    // statx gives a birth time on most file systems; others report the change time.
    let created = m.created().map_or(modified, |c| ns(Ok(c)));
    FileInfo {
        directory: m.is_dir(),
        read_only: !m.is_dir() && m.mode() & WRITE_BITS == 0,
        size: if m.is_dir() { 0 } else { m.len() },
        times: FileTimes { created, accessed: ns(m.accessed()), modified },
        id: m.ino(),
        volume: m.dev(),
    }
}

/// A host path as a C string; an interior NUL cannot name a file.
fn c_path(path: &str) -> Result<std::ffi::CString> {
    std::ffi::CString::new(path).map_err(|_| Error::new(ErrorKind::NotFound, libc::ENOENT))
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
    /// The root of drive C: (the working directory), opened on first use. Every
    /// file path resolves inside it (ADR-019).
    root: OnceLock<std::os::fd::OwnedFd>,
    /// The host's time zone, read on first use.
    time_zone: OnceLock<TimeZone>,
    /// The Wayland connection, made when the first window is shown (ADR-023).
    display: std::sync::Mutex<Display>,
}

#[derive(Default)]
enum Display {
    /// No window shown yet.
    #[default]
    Untried,
    /// No compositor, or the connection failed: windows are discarded.
    Off,
    On(Box<Wayland>),
}

impl LinuxPlatform {
    /// Run `f` on the Wayland connection, with `connect` connecting first if no
    /// window has been shown yet. A failure is logged once and turns the display
    /// off.
    fn with_display<R: Default>(&self, connect: bool, f: impl FnOnce(&mut Wayland) -> std::io::Result<R>) -> R {
        let mut display = self.display.lock().unwrap_or_else(|e| e.into_inner());
        if connect && matches!(*display, Display::Untried) {
            *display = match Wayland::connect() {
                Ok(w) => Display::On(Box::new(w)),
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        self.log(format_args!("no Wayland display, windows stay off screen: {e}"));
                    }
                    Display::Off
                }
            };
        }
        let Display::On(w) = &mut *display else {
            return R::default();
        };
        match f(w) {
            Ok(r) => r,
            Err(e) => {
                self.log(format_args!("Wayland connection lost, windows stay off screen: {e}"));
                *display = Display::Off;
                R::default()
            }
        }
    }

    /// Install the process-wide signal handlers, once.
    fn install_handlers(&self) -> Result<()> {
        install_handler(libc::SIGSYS, bathyal_sigsys_trampoline as *const () as usize)?;
        // Guest faults must reach Bathyal with the selector switched to ALLOW, or the
        // handler's own system calls would trap. This replaces Rust's stack-overflow
        // handler; a fault in Bathyal itself still ends the process.
        for signal in FAULT_SIGNALS {
            install_handler(signal, bathyal_fault_trampoline as *const () as usize)?;
        }
        Ok(())
    }

    /// Prepare the calling host thread to run a guest thread, enter it, and return
    /// once the guest thread ends. `ready` hears whether setup worked, before the
    /// guest starts.
    fn run_on_this_thread(&self, entry: GuestEntry, ready: impl FnOnce(Result<()>)) {
        if entry.teb32 != 0 && !has_fsgsbase() {
            self.log(format_args!("32-bit programs need the FSGSBASE instructions (Linux 5.9 or later on a CPU with them)"));
            return ready(Err(errno_error(libc::ENOSYS)));
        }
        WOW64.with(|w| w.set(entry.teb32 != 0));
        let stack = match self.prepare_thread(entry.teb) {
            Ok(stack) => stack,
            Err(e) => return ready(Err(e)),
        };
        ready(Ok(()));
        set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
        // From here every system call traps until the guest thread ends.
        // SAFETY: the NT personality built a valid stack, TEB and entry point; the
        // guest thread ends through end_thread, which returns here.
        unsafe {
            if entry.teb32 != 0 {
                bathyal_enter_guest32(entry.entry, entry.stack_pointer, entry.teb32, HOST_RSP.with(Cell::as_ptr));
            } else {
                bathyal_enter_guest(entry.entry, entry.stack_pointer, entry.arg0, HOST_RSP.with(Cell::as_ptr), entry.arg1);
            }
        }
        // Back on the host with the selector at ALLOW. Drop the signal stack.
        let off = libc::stack_t { ss_sp: ptr::null_mut(), ss_flags: libc::SS_DISABLE, ss_size: 0 };
        // SAFETY: the stack is no longer in use: this code runs on the host stack.
        unsafe {
            libc::sigaltstack(&off, ptr::null_mut());
            libc::munmap(stack.cast(), SIGNAL_STACK_SIZE);
        }
    }

    /// Per-thread setup: signal mask, signal stack, Syscall User Dispatch on this
    /// thread's selector, and GS. Returns the signal stack.
    fn prepare_thread(&self, teb: u64) -> Result<*mut u8> {
        // A thread spawned from a signal handler inherits its full signal mask.
        // SAFETY: an empty set is valid.
        unsafe {
            let mut none: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&mut none);
            libc::pthread_sigmask(libc::SIG_SETMASK, &none, ptr::null_mut());
        }
        // Alternate signal stack, so the handler never runs on the guest stack. It is
        // aligned to its size so the trampolines find its base, which holds this
        // thread's host FS base.
        let stack = self.map_aligned_signal_stack()?;
        let mut host_fs: u64 = 0;
        // SAFETY: ARCH_GET_FS writes the FS base to a valid u64.
        if unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_GET_FS, &mut host_fs as *mut u64) } != 0 {
            return Err(last_error());
        }
        // SAFETY: the first word of the stack we just mapped.
        unsafe { stack.cast::<u64>().write(host_fs) };
        let ss = libc::stack_t { ss_sp: stack.cast(), ss_flags: 0, ss_size: SIGNAL_STACK_SIZE };
        // SAFETY: ss describes memory we just mapped.
        if unsafe { libc::sigaltstack(&ss, ptr::null_mut()) } != 0 {
            return Err(last_error());
        }
        let start = ptr::addr_of!(bathyal_sigreturn) as libc::c_ulong;
        let end = ptr::addr_of!(bathyal_sigreturn_end) as libc::c_ulong;
        let selector = SELECTOR.with(AtomicU8::as_ptr);
        // SAFETY: the selector is this thread's and lives as long as the thread.
        if unsafe { libc::prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, start, end - start, selector) } != 0 {
            return Err(last_error());
        }
        // glibc uses FS for its thread pointer, so GS is free for the guest TEB.
        // SAFETY: setting GS base affects only GS-relative accesses, which host code
        // does not make.
        if unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SET_GS, teb) } != 0 {
            return Err(last_error());
        }
        TEB.with(|t| t.set(teb));
        Ok(stack)
    }
}

/// Drive C: on the host (ADR-019). The NT personality passes paths relative to the
/// working directory, already split on `/` with `.` and `..` removed. Each one is
/// opened with openat2 and RESOLVE_IN_ROOT from a descriptor for that directory, so
/// symbolic links are followed as if it were `/`: an absolute or `..` link target
/// stays inside the drive, as it would in a chroot. Magic links (/proc) are refused.
impl LinuxPlatform {
    fn root(&self) -> Result<libc::c_int> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        if let Some(fd) = self.root.get() {
            return Ok(fd.as_raw_fd());
        }
        // SAFETY: a valid C string; the result is a new descriptor we own.
        let fd = unsafe { libc::open(c".".as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(last_error());
        }
        // SAFETY: fd was just opened and is owned here. If another thread won the
        // race, ours is dropped and closed.
        let _ = self.root.set(unsafe { OwnedFd::from_raw_fd(fd) });
        Ok(self.root.get().expect("set above").as_raw_fd())
    }

    /// Open `path` inside drive C: with `flags` (O_CLOEXEC added) and `mode`.
    fn open_in_root(&self, path: &str, flags: libc::c_int, mode: libc::mode_t) -> Result<std::os::fd::OwnedFd> {
        use std::os::fd::FromRawFd;
        let root = self.root()?;
        let path = c_path(if path.is_empty() { "." } else { path })?;
        // SAFETY: plain data; zero is valid for every field.
        let mut how: libc::open_how = unsafe { core::mem::zeroed() };
        how.flags = (flags | libc::O_CLOEXEC) as u64;
        how.mode = if flags & (libc::O_CREAT | libc::O_TMPFILE) != 0 { u64::from(mode) } else { 0 };
        how.resolve = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS;
        // The kernel asks for a retry (EAGAIN) if a rename races the lookup.
        for _ in 0..16 {
            // SAFETY: valid descriptor, C string and open_how of the size passed.
            let fd = unsafe { libc::syscall(libc::SYS_openat2, root, path.as_ptr(), &how as *const libc::open_how, size_of::<libc::open_how>()) };
            if fd >= 0 {
                // SAFETY: a new descriptor we own.
                return Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as libc::c_int) });
            }
            let e = last_error();
            if e.code != libc::EAGAIN {
                return Err(e);
            }
        }
        Err(errno_error(libc::EAGAIN))
    }

    /// A descriptor of its own for a file or directory whose metadata changes.
    fn target_fd(&self, target: FileTarget<'_>) -> Result<std::os::fd::OwnedFd> {
        match target {
            // SAFETY: the file is open for as long as the call.
            FileTarget::Open(file) => unsafe { std::os::fd::BorrowedFd::borrow_raw(file.0 as libc::c_int) }.try_clone_to_owned().map_err(io_error),
            FileTarget::Directory(path) => self.open_in_root(path, libc::O_RDONLY | libc::O_DIRECTORY, 0),
        }
    }

    /// The directory holding `path`, opened inside drive C:, and the last component.
    fn parent_in_root<'p>(&self, path: &'p str) -> Result<(std::os::fd::OwnedFd, std::ffi::CString, &'p str)> {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = self.open_in_root(parent, libc::O_PATH | libc::O_DIRECTORY, 0)?;
        Ok((dir, c_path(name)?, name))
    }
}

/// Metadata for an open descriptor.
fn fd_info(fd: &std::os::fd::OwnedFd) -> Result<FileInfo> {
    use std::os::fd::{AsFd, AsRawFd};
    let file = std::fs::File::from(fd.as_fd().try_clone_to_owned().map_err(io_error)?);
    let mut info = file.metadata().map(|m| info(&m)).map_err(io_error)?;
    info.read_only |= info.directory && directory_is_read_only(file.as_raw_fd());
    Ok(info)
}

/// `text` with C0 and C1 control characters and DEL written as `\u{..}` escapes,
/// for host log lines that may hold guest-chosen text. Tabs stay as they are.
pub fn escape_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c != '\t' && c.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether user code may use RDFSBASE and WRFSBASE.
fn has_fsgsbase() -> bool {
    // SAFETY: getauxval has no preconditions.
    unsafe { libc::getauxval(libc::AT_HWCAP2) & HWCAP2_FSGSBASE != 0 }
}

impl LinuxPlatform {
    /// Map a signal stack of SIGNAL_STACK_SIZE bytes aligned to its size.
    fn map_aligned_signal_stack(&self) -> Result<*mut u8> {
        let p = self.map(None, 2 * SIGNAL_STACK_SIZE, Protection::ReadWrite)? as usize;
        let base = (p + SIGNAL_STACK_SIZE - 1) & !(SIGNAL_STACK_SIZE - 1);
        // SAFETY: both pieces lie inside the mapping just made and are not in use.
        unsafe {
            if base > p {
                libc::munmap(p as *mut libc::c_void, base - p);
            }
            let end = base + SIGNAL_STACK_SIZE;
            if p + 2 * SIGNAL_STACK_SIZE > end {
                libc::munmap(end as *mut libc::c_void, p + 2 * SIGNAL_STACK_SIZE - end);
            }
        }
        Ok(base as *mut u8)
    }
}

/// Free gaps in the host address space below `limit`, lowest first, from
/// /proc/self/maps.
fn free_ranges_below(limit: usize) -> Vec<(usize, usize)> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let mut gaps = Vec::new();
    // Windows' lowest user address; Linux usually refuses lower ones too.
    let mut next = 0x10000;
    for line in maps.lines() {
        let Some((range, _)) = line.split_once(' ') else { continue };
        let Some((start, end)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (usize::from_str_radix(start, 16), usize::from_str_radix(end, 16)) else { continue };
        if start >= limit {
            break;
        }
        if start > next {
            gaps.push((next, start));
        }
        next = next.max(end);
    }
    if next < limit {
        gaps.push((next, limit));
    }
    gaps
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
                return Err(errno_error(libc::EEXIST));
            }
        }
        Ok(p.cast())
    }

    fn map_below(&self, limit: usize, len: usize, prot: Protection) -> Result<*mut u8> {
        // Lowest fit first, as Windows allocates. Another thread may take a gap
        // between reading the map and mapping; then try the next one.
        for (start, end) in free_ranges_below(limit) {
            if end - start >= len {
                if let Ok(p) = self.map(Some(start), len, prot) {
                    return Ok(p);
                }
            }
        }
        Err(errno_error(libc::ENOMEM))
    }

    fn protect(&self, addr: *mut u8, len: usize, prot: Protection) -> Result<()> {
        debug_assert!((addr as usize).checked_add(len).is_some(), "protect range wraps");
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
        // MAP_FIXED replaces whatever is there, so a bad range here would unmap host memory.
        debug_assert!(len != 0 && (addr as usize).checked_add(len).is_some(), "decommit range is empty or wraps");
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

    fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<()> {
        let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        let remote = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: buf.len() };
        // SAFETY: the kernel checks the guest range and fails with EFAULT instead of
        // faulting; the local range is `buf`.
        guest_copy_result(unsafe { libc::process_vm_readv(libc::getpid(), &local, 1, &remote, 1, 0) }, buf.len())
    }

    fn write_guest(&self, addr: u64, bytes: &[u8]) -> Result<()> {
        let local = libc::iovec { iov_base: bytes.as_ptr() as *mut libc::c_void, iov_len: bytes.len() };
        let remote = libc::iovec { iov_base: addr as *mut libc::c_void, iov_len: bytes.len() };
        // SAFETY: as for read_guest. The kernel honors page protections, so a
        // read-only guest page fails with EFAULT.
        guest_copy_result(unsafe { libc::process_vm_writev(libc::getpid(), &local, 1, &remote, 1, 0) }, bytes.len())
    }

    fn std_kind(&self, stream: StdStream) -> StreamKind {
        // SAFETY: isatty has no preconditions.
        if unsafe { libc::isatty(fd(stream)) } == 1 {
            return StreamKind::Console;
        }
        // SAFETY: valid out pointer.
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        if unsafe { libc::fstat(fd(stream), &mut st) } != 0 {
            return StreamKind::Other;
        }
        match st.st_mode & libc::S_IFMT {
            libc::S_IFIFO | libc::S_IFSOCK => StreamKind::Pipe,
            libc::S_IFREG => StreamKind::File,
            _ => StreamKind::Other,
        }
    }

    fn console_size(&self) -> Option<(u16, u16)> {
        [StdStream::Output, StdStream::Error, StdStream::Input].into_iter().find_map(|stream| {
            // SAFETY: valid out pointer; a descriptor that is no terminal fails.
            let mut size: libc::winsize = unsafe { core::mem::zeroed() };
            let done = unsafe { libc::ioctl(fd(stream), libc::TIOCGWINSZ, &mut size) } == 0;
            (done && size.ws_col > 0 && size.ws_row > 0).then_some((size.ws_col, size.ws_row))
        })
    }

    fn read_std(&self, stream: StdStream, buf: &mut [u8]) -> Result<usize> {
        loop {
            // SAFETY: the slice is valid for writes.
            let n = unsafe { libc::read(fd(stream), buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = last_error();
            if e.code != libc::EINTR {
                return Err(e);
            }
        }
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
        // Log lines carry names from guests and PE files: escape control characters
        // so they cannot drive the terminal.
        let _ = writeln!(std::io::stderr(), "bathyal: {}", escape_controls(&args.to_string()));
    }

    fn exit(&self, code: u32) -> ! {
        if let Some(hook) = EXIT_HOOK.get() {
            hook(code);
        }
        // Linux keeps only the low 8 bits of an exit status.
        // SAFETY: _exit has no preconditions.
        unsafe { libc::_exit(code as libc::c_int) }
    }

    fn run_guest(&self, entry: GuestEntry, handler: &'static dyn GuestHandler) -> ! {
        if HANDLER.set(handler).is_err() {
            self.log(format_args!("run_guest called twice"));
            self.exit(127);
        }
        if let Err(e) = self.install_handlers() {
            self.log(format_args!("cannot install signal handlers: {e}"));
            self.exit(127);
        }
        self.run_on_this_thread(entry, |r| {
            if let Err(e) = r {
                self.log(format_args!("cannot start the first guest thread (Syscall User Dispatch needs Linux 5.11+): {e}"));
                self.exit(127);
            }
        });
        // The first guest thread ended without ending the process: other guest threads
        // still run, and the last one to end ends the process.
        loop {
            std::thread::park();
        }
    }

    fn spawn_guest(&self, entry: GuestEntry) -> Result<()> {
        let platform = LinuxPlatform::default();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || platform.run_on_this_thread(entry, |r| {
                let _ = tx.send(r);
            }))
            .map_err(io_error)?;
        rx.recv().unwrap_or(Err(errno_error(libc::EAGAIN)))
    }

    fn current_teb(&self) -> u64 {
        TEB.with(Cell::get)
    }

    fn wait(&self, word: &AtomicU32, expected: u32, timeout_ns: Option<u64>) -> bool {
        let ts = timeout_ns.map(|ns| libc::timespec { tv_sec: (ns / 1_000_000_000) as libc::time_t, tv_nsec: (ns % 1_000_000_000) as libc::c_long });
        let ts_ptr = ts.as_ref().map_or(ptr::null(), |t| t as *const libc::timespec);
        // SAFETY: word is a live u32; the timeout is relative (FUTEX_WAIT).
        let rc = unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG, expected, ts_ptr) };
        !(rc != 0 && last_error().code == libc::ETIMEDOUT)
    }

    fn wake(&self, word: &AtomicU32, count: u32) {
        let count = count.min(i32::MAX as u32);
        // SAFETY: word is a live u32.
        unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG, count) };
    }

    fn monotonic_ns(&self) -> u64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: valid out pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }

    fn realtime_ns(&self) -> u64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: valid out pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }

    fn cpu_times(&self) -> CpuTimes {
        // SAFETY: all-zero is a valid rusage, and the call only writes to it. It cannot
        // fail with these arguments.
        let usage = unsafe {
            let mut usage: libc::rusage = std::mem::zeroed();
            libc::getrusage(libc::RUSAGE_SELF, &mut usage);
            usage
        };
        let ns = |t: libc::timeval| t.tv_sec as u64 * 1_000_000_000 + t.tv_usec as u64 * 1_000;
        CpuTimes { user_ns: ns(usage.ru_utime), kernel_ns: ns(usage.ru_stime) }
    }

    fn time_zone(&self) -> TimeZone {
        let read = || {
            let tz = std::env::var_os("TZ").map(|tz| tz.to_string_lossy().into_owned());
            // Close enough to pick the year whose rule is written down.
            let year = 1970 + (self.realtime_ns() / 1_000_000_000 / 31_556_952) as i32;
            time_zone::host_zone(tz.as_deref(), time_zone::LOCALTIME.as_ref(), year).unwrap_or_else(|| {
                self.log(format_args!("cannot read the time zone {}; using UTC", tz.as_deref().unwrap_or(time_zone::LOCALTIME)));
                TimeZone::default()
            })
        };
        self.time_zone.get_or_init(read).clone()
    }

    fn guest_clock(&self) -> Option<u64> {
        clock::guest_clock_address()
    }

    fn processor_count(&self) -> u32 {
        std::thread::available_parallelism().map_or(1, |n| n.get() as u32)
    }

    fn sleep(&self, ns: u64) {
        if ns == 0 {
            // SAFETY: no preconditions.
            unsafe { libc::sched_yield() };
            return;
        }
        std::thread::sleep(std::time::Duration::from_nanos(ns));
    }

    fn open_file(&self, path: &str, write: bool, create_new: bool, truncate: bool) -> Result<HostFile> {
        use std::os::fd::IntoRawFd;
        let mut flags = if write || create_new { libc::O_RDWR } else { libc::O_RDONLY };
        if create_new {
            flags |= libc::O_CREAT | libc::O_EXCL;
        }
        if truncate {
            flags |= libc::O_TRUNC;
        }
        let fd = self.open_in_root(path, flags, 0o666)?;
        // Directories open read-only on Linux; the NT personality wants files only.
        if fd_info(&fd)?.directory {
            return Err(errno_error(libc::EISDIR));
        }
        Ok(HostFile(fd.into_raw_fd() as u64))
    }

    fn close_file(&self, file: HostFile) {
        // SAFETY: the fd came from open_file and is closed once.
        unsafe { libc::close(file.0 as libc::c_int) };
    }

    fn read_at(&self, file: HostFile, offset: u64, buf: &mut [u8]) -> Result<usize> {
        // SAFETY: buf is valid for its length.
        let n = unsafe { libc::pread(file.0 as libc::c_int, buf.as_mut_ptr().cast(), buf.len(), offset as libc::off_t) };
        if n < 0 { Err(last_error()) } else { Ok(n as usize) }
    }

    fn write_at(&self, file: HostFile, offset: u64, buf: &[u8]) -> Result<usize> {
        // SAFETY: buf is valid for its length.
        let n = unsafe { libc::pwrite(file.0 as libc::c_int, buf.as_ptr().cast(), buf.len(), offset as libc::off_t) };
        if n < 0 { Err(last_error()) } else { Ok(n as usize) }
    }

    fn file_size(&self, file: HostFile) -> Result<u64> {
        // SAFETY: plain fstat into a zeroed struct.
        unsafe {
            let mut st: libc::stat = core::mem::zeroed();
            if libc::fstat(file.0 as libc::c_int, &mut st) != 0 {
                return Err(last_error());
            }
            Ok(st.st_size as u64)
        }
    }

    fn flush_file(&self, file: HostFile) -> Result<()> {
        // SAFETY: plain fsync.
        if unsafe { libc::fsync(file.0 as libc::c_int) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn set_file_size(&self, file: HostFile, size: u64) -> Result<()> {
        // SAFETY: plain ftruncate.
        if unsafe { libc::ftruncate(file.0 as libc::c_int, size as libc::off_t) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn set_file_times(&self, target: FileTarget<'_>, accessed: Option<i64>, modified: Option<i64>) -> Result<()> {
        use std::os::fd::AsRawFd;
        let fd = self.target_fd(target)?;
        let before = file_times(fd.as_raw_fd())?;
        set_times(fd.as_raw_fd(), accessed, modified)?;
        // Some file systems move a time they cannot hold to the nearest they can (ext4
        // starts in 1901) and report success. Whole seconds, or two, are kept by all.
        let after = file_times(fd.as_raw_fd())?;
        let moved = |asked: Option<i64>, got: i64| asked.is_some_and(|t| t.abs_diff(got) > 2_000_000_000);
        if moved(accessed, after.accessed) || moved(modified, after.modified) {
            set_times(fd.as_raw_fd(), Some(before.accessed), Some(before.modified))?;
            return Err(errno_error(libc::EOVERFLOW));
        }
        Ok(())
    }

    fn set_read_only(&self, target: FileTarget<'_>, read_only: bool) -> Result<()> {
        use std::os::fd::AsRawFd;
        let fd = self.target_fd(target)?;
        let fd = fd.as_raw_fd();
        if let FileTarget::Directory(_) = target {
            // SAFETY: an open descriptor, a C string and a one-byte value.
            let rc = unsafe {
                if read_only {
                    libc::fsetxattr(fd, READ_ONLY_DIRECTORY.as_ptr(), c"1".as_ptr().cast(), 1, 0)
                } else {
                    libc::fremovexattr(fd, READ_ONLY_DIRECTORY.as_ptr())
                }
            };
            // Clearing: not marked, or a file system that cannot mark it.
            return match rc {
                0 => Ok(()),
                _ => match last_error() {
                    e if !read_only && matches!(e.code, libc::ENODATA | libc::EOPNOTSUPP) => Ok(()),
                    e => Err(e),
                },
            };
        }
        // SAFETY: plain fstat into a zeroed struct.
        let mode = unsafe {
            let mut st: libc::stat = core::mem::zeroed();
            if libc::fstat(fd, &mut st) != 0 {
                return Err(last_error());
            }
            st.st_mode & 0o7777
        };
        // Which write bits a read-only file had is not kept, so only its owner gets
        // write access back.
        let wanted = if read_only { mode & !WRITE_BITS } else { mode | libc::S_IWUSR };
        // SAFETY: plain fchmod.
        if wanted != mode && unsafe { libc::fchmod(fd, wanted) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn handle_info(&self, file: HostFile) -> Result<FileInfo> {
        use std::os::fd::FromRawFd;
        // SAFETY: the descriptor stays open; ManuallyDrop keeps File from closing it.
        let host = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(file.0 as libc::c_int) });
        host.metadata().map(|m| info(&m)).map_err(io_error)
    }

    fn file_info(&self, path: &str) -> Result<FileInfo> {
        fd_info(&self.open_in_root(path, libc::O_PATH, 0)?)
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>> {
        use std::os::fd::IntoRawFd;
        let dir = self.open_in_root(path, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        // SAFETY: fdopendir takes ownership of the descriptor; closedir closes it.
        let stream = unsafe { libc::fdopendir(dir.into_raw_fd()) };
        if stream.is_null() {
            return Err(last_error());
        }
        let mut names = Vec::new();
        loop {
            // SAFETY: a live stream; the entry stays valid until the next readdir.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                break;
            }
            // SAFETY: d_name is a NUL-terminated name inside the entry.
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_string_lossy().into_owned();
            if name != "." && name != ".." {
                names.push(name);
            }
        }
        // SAFETY: the stream from fdopendir, closed once.
        unsafe { libc::closedir(stream) };
        let mut entries = Vec::new();
        for name in names {
            let full = if path.is_empty() || path == "." { name.clone() } else { format!("{path}/{name}") };
            // Follow symbolic links inside the drive, as file_info does; skip
            // dangling ones.
            let Ok(info) = self.file_info(&full) else { continue };
            entries.push(DirEntry { name, info });
        }
        Ok(entries)
    }

    fn create_dir(&self, path: &str) -> Result<()> {
        use std::os::fd::AsRawFd;
        let (dir, name, _) = self.parent_in_root(path)?;
        // SAFETY: a valid directory descriptor and C string.
        if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o777) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        use std::os::fd::AsRawFd;
        let (dir, name, _) = self.parent_in_root(path)?;
        // SAFETY: as for create_dir. A symbolic link is removed, not its target.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        use std::os::fd::AsRawFd;
        let (dir, name, _) = self.parent_in_root(path)?;
        // SAFETY: as for create_dir.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> Result<()> {
        use std::os::fd::AsRawFd;
        let (from_dir, from_name, _) = self.parent_in_root(from)?;
        let (to_dir, to_name, _) = self.parent_in_root(to)?;
        let flags = if replace { 0 } else { libc::RENAME_NOREPLACE };
        // SAFETY: valid descriptors and C strings; RENAME_NOREPLACE fails if `to` exists.
        let rc = unsafe { libc::renameat2(from_dir.as_raw_fd(), from_name.as_ptr(), to_dir.as_raw_fd(), to_name.as_ptr(), flags) };
        if rc != 0 {
            return Err(last_error());
        }
        Ok(())
    }

    fn window_show(&self, width: u32, height: u32) -> u32 {
        self.with_display(true, |w| w.show(width, height))
    }

    fn window_present(&self, id: u32, pixels: &[u32], width: u32, height: u32, stride: u32) {
        self.with_display(false, |w| w.present(id, pixels, width, height, stride));
    }

    fn window_destroy(&self, id: u32) {
        self.with_display(false, |w| w.destroy(id));
    }

    fn input_poll(&self) -> Option<PointerEvent> {
        self.with_display(false, |w| w.poll())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A platform whose drive C: is `dir` instead of the working directory.
    fn rooted_at(dir: &std::path::Path) -> LinuxPlatform {
        let p = LinuxPlatform::default();
        let root = std::fs::File::open(dir).unwrap();
        let _ = p.root.set(root.into());
        p
    }

    #[test]
    fn control_characters_are_escaped_for_logs() {
        assert_eq!(escape_controls("a\x1b]52;c;x\x07b\u{9b}\tc"), "a\\u{1b}]52;c;x\\u{7}b\\u{9b}\tc");
        assert_eq!(escape_controls("kernel32.dll"), "kernel32.dll");
    }

    #[test]
    fn symbolic_links_resolve_inside_drive_c() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("bathyal-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, outside) = (base.join("c"), base.join("outside"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"host").unwrap();
        std::fs::write(root.join("a.txt"), b"guest").unwrap();
        symlink("../outside", root.join("up")).unwrap();
        symlink(&outside, root.join("absolute")).unwrap();
        symlink("/a.txt", root.join("inner")).unwrap();
        let p = rooted_at(&root);

        // Links that leave the root land inside it instead, where nothing is.
        for path in ["up/secret.txt", "absolute/secret.txt"] {
            assert_eq!(p.file_info(path).unwrap_err().kind, ErrorKind::NotFound, "{path}");
            assert_eq!(p.open_file(path, false, false, false).unwrap_err().kind, ErrorKind::NotFound, "{path}");
        }
        assert!(p.read_dir("up").is_err());
        // Creating through a link cannot reach outside either.
        assert!(p.open_file("up/new.txt", true, true, false).is_err());
        assert!(!outside.join("new.txt").exists());
        // An absolute link target means the root of C:.
        let f = p.open_file("inner", false, false, false).unwrap();
        let mut buf = [0u8; 5];
        assert_eq!(p.read_at(f, 0, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"guest");
        p.close_file(f);
        // Removing a link removes the link, not its target.
        p.remove_file("absolute").unwrap();
        assert!(outside.join("secret.txt").exists());
        let names: Vec<_> = p.read_dir(".").unwrap().into_iter().map(|e| e.name).collect();
        assert!(names.contains(&"a.txt".to_string()) && names.contains(&"inner".to_string()));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn read_only_and_times_are_kept_in_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("bathyal-attributes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("dir")).unwrap();
        let path = root.join("a.txt");
        std::fs::write(&path, b"x").unwrap();
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let p = rooted_at(&root);
        let f = p.open_file("a.txt", false, false, false).unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        let file = FileTarget::Open(f);
        p.set_read_only(file, false).unwrap();
        assert_eq!(mode(), 0o664, "already writable: unchanged");
        p.set_read_only(file, true).unwrap();
        assert_eq!(mode(), 0o444);
        assert!(p.handle_info(f).unwrap().read_only && p.file_info("a.txt").unwrap().read_only);
        p.set_read_only(file, false).unwrap();
        assert_eq!(mode(), 0o644, "only the owner writes again");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o464)).unwrap();
        p.set_read_only(file, false).unwrap();
        assert_eq!(mode(), 0o664, "the owner may write even if others already could");
        assert!(!p.file_info("a.txt").unwrap().read_only);

        // Before 1970 too, and each time without the other.
        p.set_file_times(FileTarget::Open(f), Some(-1_500_000_000), Some(1_000_000_000_123_456_700)).unwrap();
        p.set_file_times(FileTarget::Open(f), None, None).unwrap();
        let t = p.handle_info(f).unwrap().times;
        assert_eq!((t.accessed, t.modified), (-1_500_000_000, 1_000_000_000_123_456_700));
        p.set_file_times(FileTarget::Open(f), None, Some(0)).unwrap();
        let t = p.handle_info(f).unwrap().times;
        assert_eq!((t.accessed, t.modified), (-1_500_000_000, 0));
        p.set_file_times(FileTarget::Directory("dir"), None, Some(5_000_000_000)).unwrap();
        let d = p.file_info("dir").unwrap();
        assert_eq!((d.times.modified, d.read_only), (5_000_000_000, false));
        // A time the file system cannot hold is refused, not moved. One that can hold
        // the year 1700 keeps it.
        let year_1700 = -8_520_336_000_000_000_000;
        match p.set_file_times(FileTarget::Open(f), Some(0), Some(year_1700)) {
            Ok(()) => assert_eq!(p.handle_info(f).unwrap().times.modified, year_1700),
            Err(_) => assert_eq!(p.handle_info(f).unwrap().times, t),
        }
        p.close_file(f);

        // A read-only directory still takes new files.
        let dir = FileTarget::Directory("dir");
        p.set_read_only(dir, false).unwrap();
        p.set_read_only(dir, true).unwrap();
        assert!(p.file_info("dir").unwrap().read_only);
        assert!(p.read_dir("").unwrap().iter().any(|e| e.name == "dir" && e.info.read_only));
        p.close_file(p.open_file("dir/new.txt", true, true, false).unwrap());
        p.set_read_only(dir, false).unwrap();
        assert!(!p.file_info("dir").unwrap().read_only);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn guest_copies_fail_on_bad_memory_instead_of_faulting() {
        let p = LinuxPlatform::default();
        let page = p.page_size();
        let mem = p.map(None, 2 * page, Protection::ReadWrite).unwrap();
        let addr = mem as u64;
        p.write_guest(addr, b"bathyal").unwrap();
        let mut buf = [0u8; 7];
        p.read_guest(addr, &mut buf).unwrap();
        assert_eq!(&buf, b"bathyal");

        // Null, a read-only page, a no-access page, and a copy running off the end.
        assert!(p.read_guest(0, &mut buf).is_err());
        assert!(p.write_guest(8, b"x").is_err());
        p.protect(mem, page, Protection::ReadOnly).unwrap();
        assert!(p.write_guest(addr, b"x").is_err());
        assert!(p.read_guest(addr, &mut buf).is_ok());
        // SAFETY: the second page of the mapping above.
        let second = unsafe { mem.add(page) };
        p.protect(second, page, Protection::NoAccess).unwrap();
        let mut straddle = [0u8; 16];
        assert!(p.read_guest(addr + page as u64 - 8, &mut straddle).is_err());
        p.unmap(mem, 2 * page).unwrap();
    }

    #[test]
    fn host_fault_report_names_the_system_call() {
        let mut line = LineBuf::default();
        let report = host_fault_report(&mut line, libc::SIGSEGV, 1, 0x10, 0x5555_0000_1234, 0x2);
        assert_eq!(report, b"bathyal: fault inside Bathyal: signal 11 code 1 address 0x10 rip 0x555500001234, in system call 0x2\n");
        let mut line = LineBuf::default();
        let report = host_fault_report(&mut line, libc::SIGBUS, 2, 0, 0x1, NO_SYSCALL);
        assert!(report.ends_with(b", not in a system call\n"));
    }

    #[test]
    fn line_buf_cuts_instead_of_growing() {
        use fmt::Write as _;
        let mut line = LineBuf::default();
        for _ in 0..100 {
            let _ = line.write_str("abcd");
        }
        assert_eq!(line.len, 256);
    }
}
