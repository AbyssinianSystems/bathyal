// SPDX-License-Identifier: GPL-3.0-or-later
//! The process address space: Windows virtual memory over the platform's mappings.
//!
//! Every allocation starts on a 64K boundary and covers whole pages. Its pages are
//! reserved (no access) or committed with a Windows protection. Bathyal backs each
//! private allocation with one host mapping rounded up to 64K, so the unused tail
//! of the last 64K block stays unavailable to everything else, as on Windows.
//! Images are mapped by the loader and registered here, so queries see them.
//!
//! Known gaps: memory the host maps for itself (Bathyal's own heap and code) is not
//! in this table, so a query reports it as part of a free region. Guard pages,
//! write watching, placeholders, `MEM_RESET` and `MEM_TOP_DOWN` are logged and fail
//! with `STATUS_NOT_IMPLEMENTED`. Writable image pages stay `PAGE_WRITECOPY` after
//! a write; Windows then reports `PAGE_READWRITE`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use platform::{Platform, Protection};
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_CONFLICTING_ADDRESSES, STATUS_FREE_VM_NOT_AT_BASE, STATUS_INVALID_PAGE_PROTECTION,
    STATUS_INVALID_PARAMETER, STATUS_MEMORY_NOT_ALLOCATED, STATUS_NOT_COMMITTED, STATUS_NOT_IMPLEMENTED, STATUS_NO_MEMORY,
    STATUS_UNABLE_TO_FREE_VM,
};
use windows_sys::Win32::System::Memory::{
    MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_DECOMMIT, MEM_FREE, MEM_IMAGE, MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE,
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_NOCACHE, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
};

use crate::loader::align_up;

/// Allocation granularity (documented `SYSTEM_INFO.dwAllocationGranularity`).
pub const GRANULARITY: usize = 0x10000;
/// Lowest and highest user-mode addresses of a 64-bit Windows process (documented
/// `SYSTEM_INFO` values).
pub const MIN_ADDRESS: usize = 0x10000;
pub const MAX_ADDRESS: usize = 0x7FFF_FFFE_FFFF;
/// The highest user-mode address of a 32-bit process without /LARGEADDRESSAWARE.
pub const MAX_ADDRESS_WOW64: usize = 0x7FFE_FFFF;

/// A page's state inside an allocation: reserved, or committed with a protection.
const RESERVED: u32 = 0;

struct Allocation {
    /// Bytes, a whole number of pages.
    size: usize,
    /// Length of the host mapping behind it.
    span: usize,
    /// The protection given when the allocation was made.
    protect: u32,
    image: bool,
    /// The thread whose stack, TEB or TLS this is, released when it ends; `None` for
    /// guest allocations and images. A guest release clears it with the entry.
    owner: Option<u64>,
    /// Per page: `RESERVED` or the committed protection.
    pages: Vec<u32>,
}

pub struct AddressSpace {
    page: usize,
    /// The highest address an allocation may cover.
    max_address: usize,
    allocations: BTreeMap<usize, Allocation>,
}

/// The host protection for a Windows page protection. Copy-on-write is plain
/// read-write: each process has its own copy of everything already.
pub fn host_protection(protect: u32) -> Protection {
    match protect & 0xff {
        PAGE_READONLY => Protection::ReadOnly,
        PAGE_READWRITE | PAGE_WRITECOPY => Protection::ReadWrite,
        PAGE_EXECUTE | PAGE_EXECUTE_READ => Protection::ReadExecute,
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => Protection::ReadWriteExecute,
        _ => Protection::NoAccess,
    }
}

/// Check a protection argument: exactly one base protection, and no modifier
/// Bathyal does not support yet.
fn check_protection<P: Platform>(platform: &P, protect: u32) -> Result<u32, NTSTATUS> {
    let modifiers = protect & !0xff;
    if (protect & 0xff).count_ones() != 1 || modifiers & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE) != 0 {
        return Err(STATUS_INVALID_PAGE_PROTECTION);
    }
    if modifiers != 0 {
        platform.log(format_args!("page protection modifiers {modifiers:#x}: STATUS_NOT_IMPLEMENTED"));
        return Err(STATUS_NOT_IMPLEMENTED);
    }
    Ok(protect)
}

impl AddressSpace {
    pub fn new(page: usize) -> Self {
        Self { page, max_address: MAX_ADDRESS, allocations: BTreeMap::new() }
    }

    /// An address space for a 32-bit process: every allocation below 2 GB.
    pub fn new_wow64(page: usize) -> Self {
        Self { page, max_address: MAX_ADDRESS_WOW64, allocations: BTreeMap::new() }
    }

    fn page_down(&self, addr: usize) -> usize {
        addr & !(self.page - 1)
    }

    /// The allocation holding `addr`: its base and itself.
    fn find(&self, addr: usize) -> Option<(usize, &Allocation)> {
        let (&base, a) = self.allocations.range(..=addr).next_back()?;
        (addr < base + a.size).then_some((base, a))
    }

    /// The allocation holding all of the non-empty range `[start, end)`, for changes
    /// to its pages.
    fn find_range(&mut self, start: usize, end: usize) -> Option<(usize, &mut Allocation)> {
        if start >= end {
            return None;
        }
        let (&base, a) = self.allocations.range_mut(..=start).next_back()?;
        (end <= base + a.size).then_some((base, a))
    }

    /// The page-aligned end of `size` bytes at `addr`, or STATUS_INVALID_PARAMETER if
    /// the range leaves user memory. As on Windows, the limit for a 32-bit process is
    /// the 64-bit one: a range past 2 GB is valid but runs into [`Self::blocked`].
    fn range_end(&self, addr: usize, size: usize) -> Result<usize, NTSTATUS> {
        let end = addr.checked_add(size).filter(|&e| addr <= MAX_ADDRESS && e <= MAX_ADDRESS + 1);
        // Cannot overflow: the end is at most MAX_ADDRESS + 1.
        end.map(|e| align_up(e, self.page)).ok_or(STATUS_INVALID_PARAMETER)
    }

    /// Whether `addr` is above what the process may use. Windows answers calls on such
    /// addresses in a 32-bit process as if one reservation that cannot be changed
    /// started at `max_address + 1` (observed via tests/programs/vmem_wrap.c). In a
    /// 64-bit process [`Self::range_end`] rejects them first.
    fn blocked(&self, addr: usize) -> bool {
        addr > self.max_address
    }

    /// Record an image the loader mapped, with each page's protection.
    pub fn add_image(&mut self, base: usize, size: usize, pages: Vec<u32>) {
        debug_assert_eq!(pages.len(), size / self.page);
        let a = Allocation { size, span: size, protect: PAGE_EXECUTE_WRITECOPY, image: true, owner: None, pages };
        self.allocations.insert(base, a);
    }

    /// NtAllocateVirtualMemory: reserve and/or commit. `addr` 0 lets Bathyal choose.
    /// Returns the base and size actually affected.
    pub fn allocate<P: Platform>(&mut self, platform: &P, addr: usize, size: usize, kind: u32, protect: u32) -> Result<(usize, usize), NTSTATUS> {
        let supported = MEM_RESERVE | MEM_COMMIT;
        if kind & !supported != 0 {
            platform.log(format_args!("allocation type {kind:#x}: STATUS_NOT_IMPLEMENTED"));
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        if kind == 0 || size == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // Windows checks the range before the protection.
        let end = if addr == 0 {
            if size > self.max_address + 1 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            align_up(size, self.page)
        } else {
            self.range_end(addr, size)?
        };
        let protect = check_protection(platform, protect)?;
        // Documented: VirtualAlloc does not accept the copy-on-write protections.
        if matches!(protect, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY) {
            return Err(STATUS_INVALID_PAGE_PROTECTION);
        }
        // Past the top of a 32-bit process, or, with no address given, more than all of
        // user memory above the first 64K.
        if end > self.max_address + 1 || (addr == 0 && end > self.max_address + 1 - MIN_ADDRESS) {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }

        if kind & MEM_RESERVE == 0 && addr != 0 {
            let start = self.page_down(addr);
            self.commit(platform, start, end, protect)?;
            return Ok((start, end - start));
        }

        // Reserve, and commit everything reserved if asked (a null address with
        // MEM_COMMIT alone also reserves).
        let base = addr & !(GRANULARITY - 1);
        if addr != 0 && base < MIN_ADDRESS {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let size = if addr != 0 { end - base } else { align_up(size, self.page) };
        let span = align_up(size, GRANULARITY);
        let base = if addr != 0 {
            let overlaps = self.allocations.range(..base + span).next_back().is_some_and(|(&b, a)| b + a.span > base);
            if overlaps {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            platform.map(Some(base), span, Protection::NoAccess).map_err(|_| STATUS_CONFLICTING_ADDRESSES)? as usize
        } else {
            self.map_aligned(platform, span)?
        };
        self.allocations.insert(base, Allocation { size, span, protect, image: false, owner: None, pages: vec![RESERVED; size / self.page] });
        if kind & MEM_COMMIT != 0 {
            self.commit(platform, base, base + size, protect)?;
        }
        Ok((base, size))
    }

    /// Map `span` inaccessible bytes on a 64K boundary wherever the host has room.
    fn map_aligned<P: Platform>(&self, platform: &P, span: usize) -> Result<usize, NTSTATUS> {
        let len = span + GRANULARITY;
        let p = if self.max_address == MAX_ADDRESS {
            platform.map(None, len, Protection::NoAccess)
        } else {
            platform.map_below(self.max_address + 1, len, Protection::NoAccess)
        };
        let p = p.map_err(|_| STATUS_NO_MEMORY)? as usize;
        let base = align_up(p, GRANULARITY);
        let (head, tail) = (base - p, len - (base - p) - span);
        // Giving back the slack cannot fail in a way that matters: if it does, the
        // pages just stay mapped and unused.
        if head != 0 {
            let _ = platform.unmap(p as *mut u8, head);
        }
        if tail != 0 {
            let _ = platform.unmap((base + span) as *mut u8, tail);
        }
        Ok(base)
    }

    /// Commit `[start, end)`, which must lie in one private allocation. Pages
    /// already committed keep their contents and take the new protection.
    fn commit<P: Platform>(&mut self, platform: &P, start: usize, end: usize, protect: u32) -> Result<(), NTSTATUS> {
        let page = self.page;
        self.find(start).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
        let (base, a) = self.find_range(start, end).ok_or(STATUS_CONFLICTING_ADDRESSES)?;
        if a.image {
            platform.log(format_args!("commit inside an image: STATUS_NOT_IMPLEMENTED"));
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        platform.protect(start as *mut u8, end - start, host_protection(protect)).map_err(|_| STATUS_NO_MEMORY)?;
        a.pages[(start - base) / page..(end - base) / page].fill(protect);
        Ok(())
    }

    /// Mark the allocation at `base` as thread `owner`'s, for [`Self::release_owned`].
    pub fn set_owner(&mut self, base: usize, owner: u64) {
        if let Some(a) = self.allocations.get_mut(&base) {
            a.owner = Some(owner);
        }
    }

    /// Release the allocation at `base` if thread `owner` still owns it. If the
    /// guest released it (and perhaps allocated something new at the same address),
    /// nothing happens and the result is `Ok(false)`.
    pub fn release_owned<P: Platform>(&mut self, platform: &P, base: usize, owner: u64) -> Result<bool, NTSTATUS> {
        match self.allocations.get(&base) {
            Some(a) if a.owner == Some(owner) => self.free(platform, base, 0, MEM_RELEASE).map(|_| true),
            _ => Ok(false),
        }
    }

    /// NtFreeVirtualMemory: decommit a range, or release a whole allocation.
    /// Returns the base and size actually affected.
    pub fn free<P: Platform>(&mut self, platform: &P, addr: usize, size: usize, kind: u32) -> Result<(usize, usize), NTSTATUS> {
        if !matches!(kind, MEM_RELEASE | MEM_DECOMMIT) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let range_end = self.range_end(addr, size)?;
        if self.blocked(addr) {
            let not_at_base = kind == MEM_RELEASE && size == 0 && addr != self.max_address + 1;
            return Err(if not_at_base { STATUS_FREE_VM_NOT_AT_BASE } else { STATUS_INVALID_PAGE_PROTECTION });
        }
        match kind {
            MEM_RELEASE => {
                if size != 0 {
                    let start = self.page_down(addr);
                    self.find(start).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
                    self.find_range(start, range_end).ok_or(STATUS_UNABLE_TO_FREE_VM)?;
                    platform.log(format_args!("releasing part of an allocation: STATUS_NOT_IMPLEMENTED"));
                    return Err(STATUS_NOT_IMPLEMENTED);
                }
                let Some((base, a)) = self.find(addr) else { return Err(STATUS_MEMORY_NOT_ALLOCATED) };
                if base != addr {
                    return Err(STATUS_FREE_VM_NOT_AT_BASE);
                }
                if a.image {
                    platform.log(format_args!("releasing an image: STATUS_NOT_IMPLEMENTED"));
                    return Err(STATUS_NOT_IMPLEMENTED);
                }
                let (size, span) = (a.size, a.span);
                platform.unmap(base as *mut u8, span).map_err(|_| STATUS_INVALID_PARAMETER)?;
                self.allocations.remove(&base);
                Ok((base, size))
            }
            _ => {
                let page = self.page;
                let start = self.page_down(addr);
                // Size 0 means through the end of the allocation.
                let (base, a) = self.find(start).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
                let end = if size == 0 { base + a.size } else { range_end };
                let (base, a) = self.find_range(start, end).ok_or(STATUS_UNABLE_TO_FREE_VM)?;
                if a.image {
                    platform.log(format_args!("decommitting image pages: STATUS_NOT_IMPLEMENTED"));
                    return Err(STATUS_NOT_IMPLEMENTED);
                }
                platform.decommit(start as *mut u8, end - start).map_err(|_| STATUS_NO_MEMORY)?;
                a.pages[(start - base) / page..(end - base) / page].fill(RESERVED);
                Ok((start, end - start))
            }
        }
    }

    /// NtProtectVirtualMemory: every page of the range must be committed. Returns the
    /// base and size affected and the first page's previous protection.
    pub fn protect<P: Platform>(&mut self, platform: &P, addr: usize, size: usize, protect: u32) -> Result<(usize, usize, u32), NTSTATUS> {
        let protect = check_protection(platform, protect)?;
        if size == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let page = self.page;
        let start = self.page_down(addr);
        let end = self.range_end(addr, size)?;
        if self.blocked(addr) {
            return Err(STATUS_NOT_COMMITTED);
        }
        self.find(start).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
        let (base, a) = self.find_range(start, end).ok_or(STATUS_CONFLICTING_ADDRESSES)?;
        let pages = &mut a.pages[(start - base) / page..(end - base) / page];
        if pages.contains(&RESERVED) {
            return Err(STATUS_NOT_COMMITTED);
        }
        let old = pages[0];
        platform.protect(start as *mut u8, end - start, host_protection(protect)).map_err(|_| STATUS_NO_MEMORY)?;
        pages.fill(protect);
        Ok((start, end - start, old))
    }

    /// NtQueryVirtualMemory, MemoryBasicInformation: the run of pages from `addr`
    /// that share one state and protection.
    pub fn query(&self, addr: usize) -> Result<MEMORY_BASIC_INFORMATION, NTSTATUS> {
        if addr > self.max_address {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let start = self.page_down(addr);
        // SAFETY: plain data; all-zero is valid.
        let mut m: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        m.BaseAddress = start as *mut _;
        match self.find(start) {
            Some((base, a)) => {
                let first = (start - base) / self.page;
                let state = a.pages[first];
                let run = a.pages[first..].iter().take_while(|&&p| p == state).count();
                m.AllocationBase = base as *mut _;
                m.AllocationProtect = a.protect;
                m.RegionSize = run * self.page;
                m.State = if state == RESERVED { MEM_RESERVE } else { MEM_COMMIT };
                m.Protect = state;
                m.Type = if a.image { MEM_IMAGE } else { MEM_PRIVATE };
            }
            None => {
                let next = self.allocations.range(start + 1..).next().map_or(self.max_address + 1, |(&b, _)| b);
                m.RegionSize = next - start;
                m.State = MEM_FREE;
                m.Protect = PAGE_NOACCESS;
            }
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;

    use super::*;
    use crate::test_support::MockPlatform;

    const PAGE: usize = 0x1000;

    fn setup() -> (AddressSpace, &'static MockPlatform) {
        (AddressSpace::new(PAGE), Box::leak(Box::default()))
    }

    #[test]
    fn reserve_and_commit_is_64k_aligned_and_page_sized() {
        let (mut vm, p) = setup();
        let (base, size) = vm.allocate(p, 0, 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE).unwrap();
        assert_eq!((base % GRANULARITY, size), (0, PAGE));
        let m = vm.query(base).unwrap();
        assert_eq!((m.State, m.Protect, m.Type, m.RegionSize), (MEM_COMMIT, PAGE_READWRITE, MEM_PRIVATE, PAGE));
        // The rest of the 64K block is free.
        let m = vm.query(base + PAGE).unwrap();
        assert_eq!((m.State, m.AllocationBase as usize), (MEM_FREE, 0));
    }

    #[test]
    fn commit_rounds_to_pages_and_splits_regions() {
        let (mut vm, p) = setup();
        let (r, _) = vm.allocate(p, 0, 0x10_0000, MEM_RESERVE, PAGE_READWRITE).unwrap();
        assert_eq!(vm.allocate(p, r + 0x3005, 0x2000, MEM_COMMIT, PAGE_READWRITE), Ok((r + 0x3000, 0x3000)));
        let sizes: Vec<_> = [r, r + 0x3000, r + 0x6000].iter().map(|&a| {
            let m = vm.query(a).unwrap();
            (m.State, m.RegionSize)
        }).collect();
        assert_eq!(sizes, vec![(MEM_RESERVE, 0x3000), (MEM_COMMIT, 0x3000), (MEM_RESERVE, 0xfa000)]);
    }

    #[test]
    fn protect_needs_committed_pages_and_returns_the_old_protection() {
        let (mut vm, p) = setup();
        let (r, _) = vm.allocate(p, 0, 0x4000, MEM_RESERVE, PAGE_READWRITE).unwrap();
        vm.allocate(p, r + 0x1000, 0x2000, MEM_COMMIT, PAGE_READWRITE).unwrap();
        assert_eq!(vm.protect(p, r + 0x1000, 0x1000, PAGE_READONLY), Ok((r + 0x1000, 0x1000, PAGE_READWRITE)));
        assert_eq!(vm.protect(p, r, 0x1000, PAGE_READONLY), Err(STATUS_NOT_COMMITTED));
        assert_eq!(vm.protect(p, r + 0x1000, 0x2000, 0), Err(STATUS_INVALID_PAGE_PROTECTION));
        assert_eq!(vm.protect(p, r + 0x1000, 1, PAGE_READONLY | PAGE_READWRITE), Err(STATUS_INVALID_PAGE_PROTECTION));
        assert_eq!(p.protects.borrow().last().unwrap(), &(r + 0x1000, 0x1000, Protection::ReadOnly));
    }

    #[test]
    fn guard_pages_are_logged_not_implemented() {
        let (mut vm, p) = setup();
        assert_eq!(vm.allocate(p, 0, 1, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD), Err(STATUS_NOT_IMPLEMENTED));
        assert!(p.logs.borrow()[0].contains("STATUS_NOT_IMPLEMENTED"));
    }

    #[test]
    fn decommit_zeroes_and_release_rules_hold() {
        let (mut vm, p) = setup();
        let (r, _) = vm.allocate(p, 0, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE).unwrap();
        // SAFETY: committed above (the mock's memory is always accessible).
        unsafe { *(r as *mut u8) = 7 };
        assert_eq!(vm.free(p, r, 0x1000, MEM_DECOMMIT), Ok((r, 0x1000)));
        assert_eq!(unsafe { *(r as *const u8) }, 0);
        assert_eq!(vm.query(r).unwrap().State, MEM_RESERVE);
        assert_eq!(vm.free(p, r, 0x1000, MEM_RELEASE), Err(STATUS_NOT_IMPLEMENTED));
        assert_eq!(vm.free(p, r + 0x1000, 0, MEM_RELEASE), Err(STATUS_FREE_VM_NOT_AT_BASE));
        assert_eq!(vm.free(p, r, 0, 0x1234), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(vm.free(p, r, 0, MEM_RELEASE), Ok((r, 0x2000)));
        assert_eq!(*p.unmaps.borrow().last().unwrap(), (r, GRANULARITY));
        assert_eq!(vm.query(r).unwrap().State, MEM_FREE);
        assert_eq!(vm.free(p, r, 0, MEM_RELEASE), Err(STATUS_MEMORY_NOT_ALLOCATED));
    }

    #[test]
    fn overlapping_reservation_conflicts_before_touching_the_host() {
        let (mut vm, p) = setup();
        let (r, _) = vm.allocate(p, 0, 0x2000, MEM_RESERVE, PAGE_READWRITE).unwrap();
        assert_eq!(vm.allocate(p, r + 0x1234, 0x1000, MEM_RESERVE, PAGE_READWRITE), Err(STATUS_CONFLICTING_ADDRESSES));
        assert_eq!(vm.allocate(p, r + 0x40000, 0x1000, MEM_COMMIT, PAGE_READWRITE), Err(STATUS_MEMORY_NOT_ALLOCATED));
    }

    #[test]
    fn argument_errors() {
        let (mut vm, p) = setup();
        assert_eq!(vm.allocate(p, 0, 0, MEM_COMMIT, PAGE_READWRITE), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(vm.allocate(p, 0, 1, 0, PAGE_READWRITE), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(vm.allocate(p, 0, 1, MEM_COMMIT, PAGE_WRITECOPY), Err(STATUS_INVALID_PAGE_PROTECTION));
        assert_eq!(vm.query(MAX_ADDRESS + 1).err(), Some(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn ranges_that_wrap_fail_before_touching_the_host() {
        let (mut vm, p) = setup();
        let (r, _) = vm.allocate(p, 0, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE).unwrap();
        // addr + size fits in a usize, but rounding it up to a page does not.
        let size = usize::MAX - r - 1;
        let protects = p.protects.borrow().len();
        assert_eq!(vm.free(p, r, size, MEM_DECOMMIT), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(vm.protect(p, r, size, PAGE_READONLY), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(vm.free(p, r, usize::MAX, MEM_DECOMMIT), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(p.protects.borrow().len(), protects);
        assert_eq!(vm.query(r).unwrap().State, MEM_COMMIT);
    }

    #[test]
    fn ranges_past_the_top_match_windows() {
        let (mut vm, p) = setup();
        let (r, _) = vm.allocate(p, 0, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE).unwrap();
        let top = MAX_ADDRESS + 1;
        for size in [usize::MAX, top - r + 1] {
            assert_eq!(vm.allocate(p, r, size, MEM_COMMIT, PAGE_READWRITE), Err(STATUS_INVALID_PARAMETER));
            assert_eq!(vm.free(p, r, size, MEM_RELEASE), Err(STATUS_INVALID_PARAMETER));
        }
        assert_eq!(vm.allocate(p, r, top - r, MEM_COMMIT, PAGE_READWRITE), Err(STATUS_CONFLICTING_ADDRESSES));
        assert_eq!(vm.protect(p, r, top - r, PAGE_READONLY), Err(STATUS_CONFLICTING_ADDRESSES));
        assert_eq!(vm.free(p, r, top - r, MEM_DECOMMIT), Err(STATUS_UNABLE_TO_FREE_VM));
        assert_eq!(vm.free(p, r, top - r, MEM_RELEASE), Err(STATUS_UNABLE_TO_FREE_VM));
        assert_eq!(vm.allocate(p, 0, usize::MAX, MEM_RESERVE, 0), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(vm.allocate(p, 0, top, MEM_RESERVE, PAGE_READWRITE), Err(STATUS_CONFLICTING_ADDRESSES));
        assert_eq!(vm.free(p, top, 0, MEM_RELEASE), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn a_32_bit_process_sees_a_fixed_reservation_above_its_top() {
        let mut vm = AddressSpace::new_wow64(PAGE);
        let p: &MockPlatform = Box::leak(Box::default());
        let top = MAX_ADDRESS_WOW64 + 1;
        assert_eq!(vm.allocate(p, 0, top + 1, MEM_RESERVE, PAGE_READWRITE), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(vm.allocate(p, top, 1, MEM_RESERVE, PAGE_READWRITE), Err(STATUS_CONFLICTING_ADDRESSES));
        assert_eq!(vm.allocate(p, top - PAGE, 0xffff_ffff, MEM_RESERVE, PAGE_READWRITE), Err(STATUS_CONFLICTING_ADDRESSES));
        assert_eq!(vm.protect(p, top, 1, PAGE_READONLY), Err(STATUS_NOT_COMMITTED));
        assert_eq!(vm.free(p, top, 1, MEM_DECOMMIT), Err(STATUS_INVALID_PAGE_PROTECTION));
        assert_eq!(vm.free(p, top, 0, MEM_RELEASE), Err(STATUS_INVALID_PAGE_PROTECTION));
        assert_eq!(vm.free(p, 0xffff_f000, 0, MEM_RELEASE), Err(STATUS_FREE_VM_NOT_AT_BASE));
    }

    #[test]
    fn owned_regions_are_released_only_while_still_owned() {
        let (mut vm, p) = setup();
        let (a, _) = vm.allocate(p, 0, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE).unwrap();
        vm.set_owner(a, 7);
        // The guest releases the thread's region itself: the thread's end skips it.
        vm.free(p, a, 0, MEM_RELEASE).unwrap();
        assert_eq!(vm.release_owned(p, a, 7), Ok(false));
        // A guest allocation (owned by no thread) is never released for a thread.
        let (b, _) = vm.allocate(p, 0, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE).unwrap();
        assert_eq!(vm.release_owned(p, b, 7), Ok(false));
        assert_eq!(vm.query(b).unwrap().State, MEM_COMMIT);
        vm.set_owner(b, 7);
        assert_eq!(vm.release_owned(p, b, 8), Ok(false));
        assert_eq!(vm.release_owned(p, b, 7), Ok(true));
        assert_eq!(vm.query(b).unwrap().State, MEM_FREE);
    }

    #[test]
    fn images_merge_pages_with_equal_protection() {
        let (mut vm, _) = setup();
        let base = 0x1_4000_0000;
        vm.add_image(base, 0x5000, vec![PAGE_READONLY, PAGE_EXECUTE_READ, PAGE_READONLY, PAGE_READONLY, PAGE_WRITECOPY]);
        let m = vm.query(base + 0x2800).unwrap();
        assert_eq!((m.BaseAddress as usize, m.RegionSize, m.Protect, m.Type), (base + 0x2000, 0x2000, PAGE_READONLY, MEM_IMAGE));
        assert_eq!((m.AllocationBase as usize, m.AllocationProtect), (base, PAGE_EXECUTE_WRITECOPY));
    }
}
