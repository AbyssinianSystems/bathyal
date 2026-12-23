// SPDX-License-Identifier: GPL-3.0-or-later
//! The clock guest code reads without a system call (ADR-021).
//!
//! Linux already maps such a clock into every process: the vDSO's
//! `__vdso_clock_gettime`, which reads the TSC and scales it with parameters the
//! kernel keeps current. `guest_clock` wraps it for guest callers. It is the clock
//! `monotonic_ns` and `realtime_ns` read, so guest times and wait timeouts agree.
//!
//! When the kernel's clock source cannot be read from user mode, which can change
//! while the process runs, the vDSO makes a real `clock_gettime` system call instead.
//! From guest code that raises SIGSYS like any other; `forward` answers it, so the
//! clock stays correct and only gets slower.

use core::ffi::CStr;
use core::mem::transmute;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

use platform::GUEST_CLOCK_REALTIME;

type ClockGettime = unsafe extern "sysv64" fn(clock: libc::clockid_t, out: *mut libc::timespec) -> libc::c_int;

/// `__vdso_clock_gettime`, set by `guest_clock_address` before any guest code runs.
static VDSO_CLOCK_GETTIME: AtomicUsize = AtomicUsize::new(0);
/// The vDSO image's address range.
static VDSO_START: AtomicUsize = AtomicUsize::new(0);
static VDSO_END: AtomicUsize = AtomicUsize::new(0);

/// Find the vDSO clock and return `guest_clock`'s address, or `None` without a vDSO.
pub fn guest_clock_address() -> Option<u64> {
    // SAFETY: getauxval has no preconditions. The kernel's vDSO, if there is one, is a
    // complete ELF image that stays mapped, so its headers are readable. RTLD_NOLOAD
    // only returns a handle to the object glibc already lists.
    unsafe {
        let header = libc::getauxval(libc::AT_SYSINFO_EHDR) as *const libc::Elf64_Ehdr;
        if header.is_null() {
            return None;
        }
        let segments = header.cast::<u8>().add((*header).e_phoff as usize).cast::<libc::Elf64_Phdr>();
        let size = (0..usize::from((*header).e_phnum))
            .map(|i| &*segments.add(i))
            .filter(|s| s.p_type == libc::PT_LOAD)
            .map(|s| (s.p_vaddr + s.p_memsz) as usize)
            .max()?;
        let handle = libc::dlopen(c"linux-vdso.so.1".as_ptr(), libc::RTLD_LAZY | libc::RTLD_NOLOAD);
        if handle.is_null() {
            return None;
        }
        const NAME: &CStr = c"__vdso_clock_gettime";
        let function = libc::dlsym(handle, NAME.as_ptr());
        if function.is_null() {
            return None;
        }
        VDSO_START.store(header as usize, Ordering::Relaxed);
        VDSO_END.store(header as usize + size, Ordering::Relaxed);
        VDSO_CLOCK_GETTIME.store(function as usize, Ordering::Release);
    }
    Some(guest_clock as *const () as u64)
}

/// `Platform::guest_clock`'s function. It runs as guest code, on the guest's stack with
/// the guest's FS base: it must not touch thread-local storage or make system calls.
unsafe extern "win64" fn guest_clock(clock: u32) -> u64 {
    let id = if clock == GUEST_CLOCK_REALTIME { libc::CLOCK_REALTIME } else { libc::CLOCK_MONOTONIC };
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: guest code gets this function's address only from guest_clock_address,
    // which stored the vDSO function first. `ts` is a valid out pointer.
    unsafe {
        let read: ClockGettime = transmute(VDSO_CLOCK_GETTIME.load(Ordering::Acquire));
        read(id, &mut ts);
    }
    (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64)
}

/// Answer a trapped system call if it is the vDSO's own `clock_gettime`. Returns
/// whether it was. Called from the SIGSYS handler with the selector at ALLOW.
pub fn forward(uc: &mut libc::ucontext_t) -> bool {
    let g = &mut uc.uc_mcontext.gregs;
    let pc = g[libc::REG_RIP as usize] as usize;
    let vdso = VDSO_START.load(Ordering::Relaxed)..VDSO_END.load(Ordering::Relaxed);
    if !vdso.contains(&pc) || g[libc::REG_RAX as usize] != libc::SYS_clock_gettime {
        return false;
    }
    // SAFETY: the kernel checks the out pointer, so a guest that jumps here with a bad
    // one gets an error. A failed call sets errno, which is this host thread's.
    let result = unsafe { libc::syscall(libc::SYS_clock_gettime, g[libc::REG_RDI as usize], g[libc::REG_RSI as usize]) };
    g[libc::REG_RAX as usize] = if result == 0 {
        0
    } else {
        // SAFETY: errno's location is always valid.
        -libc::greg_t::from(unsafe { ptr::read(libc::__errno_location()) })
    };
    true
}

#[cfg(test)]
mod tests {
    use platform::{Platform, GUEST_CLOCK_MONOTONIC};

    use super::*;
    use crate::LinuxPlatform;

    #[test]
    fn guest_clock_agrees_with_the_platform_clocks() {
        let platform = LinuxPlatform::default();
        let address = platform.guest_clock().expect("a vDSO");
        // SAFETY: the address is guest_clock's.
        let read: unsafe extern "win64" fn(u32) -> u64 = unsafe { transmute(address as usize) };
        for _ in 0..1000 {
            let before = platform.monotonic_ns();
            // SAFETY: as above.
            let now = unsafe { read(GUEST_CLOCK_MONOTONIC) };
            assert!((before..=platform.monotonic_ns()).contains(&now));
        }
        // SAFETY: as above. The wall clock may be stepped, so allow a second.
        assert!(unsafe { read(GUEST_CLOCK_REALTIME) }.abs_diff(platform.realtime_ns()) < 1_000_000_000);
    }

    #[test]
    fn forwards_only_the_vdso_clock_call() {
        guest_clock_address().expect("a vDSO");
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: all-zero is a valid ucontext_t.
        let mut uc: libc::ucontext_t = unsafe { core::mem::zeroed() };
        let mut call = |pc: usize, number: libc::c_long, out: usize| {
            let g = &mut uc.uc_mcontext.gregs;
            g[libc::REG_RIP as usize] = pc as libc::greg_t;
            g[libc::REG_RAX as usize] = number;
            g[libc::REG_RDI as usize] = libc::greg_t::from(libc::CLOCK_MONOTONIC);
            g[libc::REG_RSI as usize] = out as libc::greg_t;
            (forward(&mut uc), uc.uc_mcontext.gregs[libc::REG_RAX as usize])
        };
        let (vdso, out) = (VDSO_START.load(Ordering::Relaxed), &raw mut ts as usize);
        assert_eq!(call(vdso + 0x800, libc::SYS_clock_gettime, out), (true, 0));
        assert_eq!(call(vdso + 0x800, libc::SYS_clock_gettime, 8), (true, -libc::greg_t::from(libc::EFAULT)));
        assert!(!call(vdso + 0x800, libc::SYS_getpid, out).0);
        assert!(!call(vdso - 1, libc::SYS_clock_gettime, out).0);
        assert!(ts.tv_sec > 0 || ts.tv_nsec > 0);
    }
}
