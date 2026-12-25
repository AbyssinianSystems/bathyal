// SPDX-License-Identifier: GPL-3.0-or-later
//! NT system call dispatch.
//!
//! Every guest system call, from any guest thread, lands in [`Shared::syscall`] with
//! Bathyal's call number (see [`crate::abi`]). Calls that block (waits, sleeps) run
//! there without holding the lock on the process state, [`Nt`]; every other call
//! runs in [`Nt::syscall`] under it. Unknown numbers and unsupported argument
//! combinations are logged and fail with `STATUS_NOT_IMPLEMENTED`.
//!
//! Guest pointers are read and written through [`crate::guest`], so a bad one
//! returns `STATUS_ACCESS_VIOLATION` instead of faulting in Bathyal (ADR-020).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};


use platform::{GuestContext, GuestEntry, GuestFault, GuestHandler, Platform, StdStream, SyscallFrame};
use windows_sys::Win32::Foundation::{STATUS_LOCK_NOT_GRANTED, 
    NTSTATUS, STATUS_DATATYPE_MISALIGNMENT, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, STATUS_INFO_LENGTH_MISMATCH, STATUS_MUTANT_NOT_OWNED,
    STATUS_OBJECT_TYPE_MISMATCH, STATUS_SEMAPHORE_LIMIT_EXCEEDED, STATUS_TIMEOUT, STATUS_UNHANDLED_EXCEPTION, STATUS_INVALID_USER_BUFFER,
};
use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, EXCEPTION_RECORD, EXCEPTION_RECORD32};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION;

use crate::abi;
use crate::guest;
use crate::{exception, exception32};
use crate::handles::{Handles, Object, CURRENT_PROCESS};
use crate::objects::{self, Event, Mutant, Semaphore};
use crate::sync::Lock;
use crate::thread::{self, Thread, TlsTemplate};
use crate::vm::AddressSpace;
use crate::waits::WaitQueues;

/// What the process needs to start threads.
#[derive(Clone, Copy, Default)]
pub struct ThreadSetup {
    pub peb: u64,
    /// Guest ntdll's `BathyalThreadStart`.
    pub start: u64,
    /// The executable's stack reservation, used when a thread asks for none.
    pub stack_reserve: usize,
    pub tls: Option<TlsTemplate>,
    /// A 32-bit process: threads get a 32-bit TEB and run in compatibility mode.
    pub wow64: bool,
}

/// The process state, behind [`Shared`]'s lock.
pub struct Nt<P: Platform + 'static> {
    pub(crate) platform: &'static P,
    pub(crate) handles: Handles,
    vm: AddressSpace,
    /// Guest ntdll's `BathyalExceptionDispatcher`. Until set, faults end the process.
    dispatcher: u64,
    /// Running threads by TEB address.
    threads: BTreeMap<u64, Arc<Thread>>,
    next_thread_id: u64,
    setup: ThreadSetup,
    /// Blocked waits, by the objects they wait for.
    waits: WaitQueues,
    /// Bumped after every byte-range unlock; blocked lock requests wait on it.
    unlocks: Arc<AtomicU32>,
    /// Byte-range locks held through file objects.
    pub(crate) locks: Vec<crate::files::ByteLock>,
    /// Files to delete when their last handle closes.
    pub(crate) delete_on_close: Vec<crate::files::DeleteOnClose>,
    console: Console,
    /// When the process started, in `Platform::realtime_ns` time.
    pub(crate) started_ns: u64,
}

impl<P: Platform> Nt<P> {
    pub fn new(platform: &'static P, handles: Handles, vm: AddressSpace) -> Self {
        Self {
            platform,
            handles,
            vm,
            dispatcher: 0,
            threads: BTreeMap::new(),
            next_thread_id: thread::MAIN_THREAD_ID,
            setup: ThreadSetup::default(),
            waits: WaitQueues::default(),
            unlocks: Arc::new(AtomicU32::new(0)),
            locks: Vec::new(),
            delete_on_close: Vec::new(),
            console: Console::default(),
            started_ns: platform.realtime_ns(),
        }
    }

    /// Satisfy the waits a change to `object` allows, and wake only their threads.
    fn signal(&mut self, object: &Object) {
        let threads = &self.threads;
        let alive = |id: u64| threads.values().any(|t| t.id == id);
        for waiter in self.waits.satisfy(object, &alive) {
            self.platform.wake(&waiter.done, 1);
        }
    }

    /// Wake every blocked byte-range lock request to try again.
    pub(crate) fn signal_unlock(&self) {
        self.unlocks.fetch_add(1, Ordering::Release);
        self.platform.wake(&self.unlocks, u32::MAX);
    }

    /// The calling thread's id, or 0 outside any known thread.
    fn current_id(&self) -> u64 {
        self.current_thread().map_or(0, |t| t.id)
    }

    /// Try to satisfy a wait for the calling thread.
    fn try_wait(&self, objects: &[Object], all: bool) -> Option<NTSTATUS> {
        let alive = |id: u64| self.threads.values().any(|t| t.id == id);
        objects::try_wait(objects, all, self.current_id(), &alive)
    }

    /// Insert a new object's handle at a guest pointer.
    fn new_handle(&mut self, out: u64, object: Object) -> Result<(), NTSTATUS> {
        if out == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let handle = self.handles.insert(object);
        if let Err(status) = guest::write(self.platform, out, handle) {
            self.handles.remove(handle);
            return Err(status);
        }
        Ok(())
    }

    /// Unnamed objects only, so far: object attributes are refused.
    fn check_attributes(&self, call: &str, attributes: u64) -> Result<(), NTSTATUS> {
        if attributes != 0 {
            return Err(self.not_implemented(format_args!("{call} with object attributes")));
        }
        Ok(())
    }

    /// NtCreateEvent(*EventHandle, DesiredAccess, ObjectAttributes, EventType,
    /// InitialState). EventType 0 is a notification (manual reset) event, 1 a
    /// synchronization (auto reset) event.
    fn create_event(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        self.check_attributes("NtCreateEvent", f.arg(2))?;
        let manual = match f.arg(3) {
            0 => true,
            1 => false,
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        self.new_handle(f.arg(0), Object::Event(Event::new(manual, f.arg(4) as u8 != 0)))
    }

    fn event(&self, handle: u64) -> Result<Arc<Event>, NTSTATUS> {
        match self.handles.get(handle) {
            Some(Object::Event(e)) => Ok(e),
            Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => Err(STATUS_INVALID_HANDLE),
        }
    }

    /// NtSetEvent(EventHandle, *PreviousState) and NtResetEvent(EventHandle,
    /// *PreviousState).
    fn set_event(&mut self, f: &dyn SyscallFrame, signaled: bool) -> Result<(), NTSTATUS> {
        let event = self.event(f.arg(0))?;
        let previous = event.signaled.swap(signaled, Ordering::Relaxed);
        if signaled {
            self.signal(&Object::Event(event));
        }
        guest::write_optional(self.platform, f.arg(1), i32::from(previous))
    }

    /// NtCreateMutant(*MutantHandle, DesiredAccess, ObjectAttributes, InitialOwner)
    fn create_mutant(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        self.check_attributes("NtCreateMutant", f.arg(2))?;
        let owned = f.arg(3) as u8 != 0;
        let mutant = Mutant {
            owner: AtomicU64::new(if owned { self.current_id() } else { 0 }),
            recursion: AtomicU32::new(u32::from(owned)),
        };
        self.new_handle(f.arg(0), Object::Mutant(Arc::new(mutant)))
    }

    /// NtReleaseMutant(MutantHandle, *PreviousCount). The previous count is reported
    /// as Windows' mutant count: 1 when free, minus the recursion when owned.
    fn release_mutant(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let mutant = match self.handles.get(f.arg(0)) {
            Some(Object::Mutant(m)) => m,
            Some(_) => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        if mutant.owner.load(Ordering::Relaxed) != self.current_id() {
            return Err(STATUS_MUTANT_NOT_OWNED);
        }
        let recursion = mutant.recursion.fetch_sub(1, Ordering::Relaxed);
        if recursion == 1 {
            mutant.owner.store(0, Ordering::Relaxed);
            self.signal(&Object::Mutant(mutant));
        }
        guest::write_optional(self.platform, f.arg(1), 1 - recursion as i32)
    }

    /// NtCreateSemaphore(*SemaphoreHandle, DesiredAccess, ObjectAttributes,
    /// InitialCount, MaximumCount)
    fn create_semaphore(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        self.check_attributes("NtCreateSemaphore", f.arg(2))?;
        let (initial, maximum) = (f.arg(3) as i32, f.arg(4) as i32);
        if maximum <= 0 || initial < 0 || initial > maximum {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.new_handle(f.arg(0), Object::Semaphore(Arc::new(Semaphore { count: AtomicI32::new(initial), maximum })))
    }

    /// NtReleaseSemaphore(SemaphoreHandle, ReleaseCount, *PreviousCount)
    fn release_semaphore(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let semaphore = match self.handles.get(f.arg(0)) {
            Some(Object::Semaphore(s)) => s,
            Some(_) => return Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => return Err(STATUS_INVALID_HANDLE),
        };
        let release = f.arg(1) as i32;
        if release <= 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let count = semaphore.count.load(Ordering::Relaxed);
        if count.checked_add(release).is_none_or(|n| n > semaphore.maximum) {
            return Err(STATUS_SEMAPHORE_LIMIT_EXCEEDED);
        }
        semaphore.count.store(count + release, Ordering::Relaxed);
        self.signal(&Object::Semaphore(semaphore));
        guest::write_optional(self.platform, f.arg(2), count)
    }

    pub fn set_exception_dispatcher(&mut self, dispatcher: u64) {
        self.dispatcher = dispatcher;
    }

    pub fn set_thread_setup(&mut self, setup: ThreadSetup) {
        self.setup = setup;
    }

    /// Allocate a thread's memory and record it as running. Returns it and its
    /// initial stack pointer; the caller starts it.
    pub fn new_thread(&mut self, reserve: usize) -> Result<(Arc<Thread>, u64), NTSTATUS> {
        let reserve = if reserve == 0 { self.setup.stack_reserve } else { reserve };
        let (thread, rsp) = thread::create(self.platform, &mut self.vm, self.setup.peb, self.setup.tls, self.next_thread_id, reserve, self.setup.wow64)?;
        self.next_thread_id += 4;
        self.threads.insert(thread.teb, thread.clone());
        Ok((thread, rsp))
    }

    fn current_thread(&self) -> Option<&Arc<Thread>> {
        self.threads.get(&self.platform.current_teb())
    }

    /// The thread a handle names: the current thread for `NtCurrentThread()`.
    fn thread_for(&self, handle: u64) -> Result<Arc<Thread>, NTSTATUS> {
        if handle == abi::CURRENT_THREAD {
            return self.current_thread().cloned().ok_or(STATUS_INVALID_HANDLE);
        }
        match self.handles.get(handle) {
            Some(Object::Thread(t)) => Ok(t),
            Some(_) => Err(STATUS_OBJECT_TYPE_MISMATCH),
            None => Err(STATUS_INVALID_HANDLE),
        }
    }

    /// BathyalCreateThread(StartRoutine, Argument, Flags, StackCommit, StackReserve,
    /// *ThreadHandle, *ThreadId)
    fn create_thread(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (start, argument, flags, commit, reserve, handle_out, id_out) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3), f.arg(4), f.arg(5), f.arg(6));
        if flags != 0 {
            return Err(self.not_implemented(format_args!("BathyalCreateThread flags {flags:#x}")));
        }
        if start == 0 || handle_out == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let reserve = if reserve == 0 { self.setup.stack_reserve as u64 } else { reserve };
        let reserve = usize::try_from(reserve.max(commit)).unwrap_or(thread::MAX_STACK);
        let (thread, rsp) = self.new_thread(reserve)?;
        let entry = thread_entry(&thread, self.setup.start, rsp, start, argument);
        if let Err(e) = self.platform.spawn_guest(entry) {
            self.platform.log(format_args!("cannot start a guest thread: {e}"));
            self.threads.remove(&thread.teb);
            thread.release(self.platform, &mut self.vm);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let handle = self.handles.insert(Object::Thread(thread.clone()));
        // The thread already runs; a bad out pointer still fails the call, as on
        // Windows when its probe fails after the thread is made.
        guest::write(self.platform, handle_out, handle)?;
        guest::write_optional(self.platform, id_out, thread.id as u32)
    }

    /// NtTerminateThread(ThreadHandle, ExitStatus): the current thread only. Ending
    /// the last thread ends the process with its status.
    fn terminate_thread(&mut self, f: &mut dyn SyscallFrame) -> NTSTATUS {
        let (handle, status) = (f.arg(0), f.arg(1) as u32);
        if handle != abi::CURRENT_THREAD {
            return self.not_implemented(format_args!("NtTerminateThread on handle {handle:#x}"));
        }
        let Some(thread) = self.threads.remove(&self.platform.current_teb()) else {
            return STATUS_INVALID_HANDLE;
        };
        if self.threads.is_empty() {
            self.exit(status);
        }
        thread.end(self.platform, &mut self.vm, status);
        let id = thread.id;
        self.signal(&Object::Thread(thread));
        // The mutants it still held are abandoned.
        for mutant in self.waits.mutants_of(id) {
            self.signal(&mutant);
        }
        f.end_thread();
        STATUS_SUCCESS
    }

    /// NtClose(Handle)
    pub(crate) fn close(&mut self, handle: u64) -> NTSTATUS {
        if handle == CURRENT_PROCESS || handle == abi::CURRENT_THREAD {
            return STATUS_SUCCESS;
        }
        match self.handles.remove(handle) {
            Some(Object::File(file)) => {
                // The last reference: waits never hold files, so no other clone outlives this.
                self.release_locks(&file);
                self.delete_closed(&file);
                if let Some(file) = Arc::into_inner(file) {
                    self.platform.close_file(file.host);
                }
                STATUS_SUCCESS
            }
            Some(_) => STATUS_SUCCESS,
            None => STATUS_INVALID_HANDLE,
        }
    }

    /// End the process.
    fn exit(&self, status: u32) -> ! {
        self.delete_at_exit();
        self.platform.exit(status)
    }

    /// NtQueryInformationThread(ThreadHandle, Class, Information, Length, *ReturnLength):
    /// Bathyal's exit status class only.
    fn query_information_thread(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (handle, class, info, length, returned) = (f.arg(0), f.arg(1) as u32, f.arg(2), f.arg(3), f.arg(4));
        if class != abi::THREAD_INFO_BATHYAL_EXIT_STATUS {
            return Err(self.not_implemented(format_args!("NtQueryInformationThread class {class}")));
        }
        if length != 4 {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        let thread = self.thread_for(handle)?;
        guest::write(self.platform, info, thread.exit_status() as u32)?;
        guest::write_optional(self.platform, returned, 4u32)
    }

    /// End the process for an exception nothing handled, as Windows does with the
    /// exception code as the exit code.
    fn unhandled(&self, code: NTSTATUS, address: u64, why: &str) -> ! {
        self.platform.log(format_args!("unhandled exception {:#x} at {address:#x}: {why}", code as u32));
        self.exit(code as u32)
    }

    /// NtContinue(Context, TestAlert)
    fn continue_(&mut self, f: &mut dyn SyscallFrame) -> NTSTATUS {
        let (context, alert) = (f.arg(0), f.arg(1));
        if context == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if alert != 0 {
            return self.not_implemented(format_args!("NtContinue with TestAlert"));
        }
        let mut regs = f.context();
        // A 32-bit process passes the x86 layout.
        let read = if self.setup.wow64 {
            guest::read(self.platform, context).map(|c| exception32::apply_wow64(&c, &mut regs))
        } else {
            guest::read::<CONTEXT, _>(self.platform, context).map(|c| exception::apply_windows(&c, &mut regs))
        };
        if let Err(status) = read {
            return status;
        }
        f.set_context(&regs);
        STATUS_SUCCESS
    }

    /// NtRaiseException(ExceptionRecord, Context, FirstChance). Guest ntdll raises
    /// with FirstChance FALSE once dispatch found no handler: the process ends.
    fn raise_exception(&mut self, f: &mut dyn SyscallFrame) -> NTSTATUS {
        let (record, context, first) = (f.arg(0), f.arg(1), f.arg(2) as u8);
        if record == 0 || context == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if first != 0 {
            return self.not_implemented(format_args!("NtRaiseException first chance"));
        }
        // A 32-bit process passes the x86 layout.
        let read = if self.setup.wow64 {
            guest::read::<EXCEPTION_RECORD32, _>(self.platform, record).map(|r| (r.ExceptionCode, u64::from(r.ExceptionAddress)))
        } else {
            guest::read::<EXCEPTION_RECORD, _>(self.platform, record).map(|r| (r.ExceptionCode, r.ExceptionAddress as u64))
        };
        let (code, address) = match read {
            Ok(r) => r,
            Err(status) => return status,
        };
        self.unhandled(code, address, "no handler")
    }

    /// Virtual memory calls act on the current process only, so far.
    fn check_process(&self, call: &str, process: u64) -> Result<(), NTSTATUS> {
        if process == CURRENT_PROCESS {
            Ok(())
        } else {
            Err(self.not_implemented(format_args!("{call} on handle {process:#x}")))
        }
    }

    /// NtAllocateVirtualMemory(ProcessHandle, *BaseAddress, ZeroBits, *RegionSize,
    /// AllocationType, Protect)
    fn allocate_virtual_memory(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (process, base, zero_bits, size, kind, protect) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3), f.arg(4) as u32, f.arg(5) as u32);
        self.check_process("NtAllocateVirtualMemory", process)?;
        if zero_bits != 0 {
            return Err(self.not_implemented(format_args!("NtAllocateVirtualMemory with ZeroBits")));
        }
        if base == 0 || size == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (want_base, want_size) = (guest::read::<usize, _>(self.platform, base)?, guest::read::<usize, _>(self.platform, size)?);
        let (b, s) = self.vm.allocate(self.platform, want_base, want_size, kind, protect)?;
        guest::write(self.platform, base, b)?;
        guest::write(self.platform, size, s)
    }

    /// NtFreeVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize, FreeType)
    fn free_virtual_memory(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (process, base, size, kind) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3) as u32);
        self.check_process("NtFreeVirtualMemory", process)?;
        if base == 0 || size == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (want_base, want_size) = (guest::read::<usize, _>(self.platform, base)?, guest::read::<usize, _>(self.platform, size)?);
        let (b, s) = self.vm.free(self.platform, want_base, want_size, kind)?;
        guest::write(self.platform, base, b)?;
        guest::write(self.platform, size, s)
    }

    /// NtProtectVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize, NewProtect,
    /// *OldProtect)
    fn protect_virtual_memory(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (process, base, size, protect, old) = (f.arg(0), f.arg(1), f.arg(2), f.arg(3) as u32, f.arg(4));
        self.check_process("NtProtectVirtualMemory", process)?;
        if base == 0 || size == 0 || old == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (want_base, want_size) = (guest::read::<usize, _>(self.platform, base)?, guest::read::<usize, _>(self.platform, size)?);
        let (b, s, o) = self.vm.protect(self.platform, want_base, want_size, protect)?;
        guest::write(self.platform, base, b)?;
        guest::write(self.platform, size, s)?;
        guest::write(self.platform, old, o)
    }

    /// NtQueryVirtualMemory(ProcessHandle, BaseAddress, MemoryInformationClass,
    /// MemoryInformation, MemoryInformationLength, *ReturnLength)
    fn query_virtual_memory(&mut self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (process, addr, class, buffer, length, returned) = (f.arg(0), f.arg(1) as usize, f.arg(2), f.arg(3), f.arg(4) as usize, f.arg(5));
        self.check_process("NtQueryVirtualMemory", process)?;
        // MemoryBasicInformation is class 0.
        if class != 0 {
            return Err(self.not_implemented(format_args!("NtQueryVirtualMemory class {class}")));
        }
        let size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        if length < size {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        if buffer == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let info = self.vm.query(addr)?;
        guest::write(self.platform, buffer, info)?;
        guest::write_optional(self.platform, returned, size)
    }

    pub(crate) fn not_implemented(&self, what: core::fmt::Arguments<'_>) -> NTSTATUS {
        self.platform.log(format_args!("{what}: STATUS_NOT_IMPLEMENTED"));
        STATUS_NOT_IMPLEMENTED
    }

    /// A guest DLL reports a call to a function Bathyal has not implemented.
    fn guest_not_implemented(&self, name: u64, len: usize) -> NTSTATUS {
        let bytes = guest::read_bytes(self.platform, name, len.min(256)).unwrap_or_default();
        let name = core::str::from_utf8(&bytes).unwrap_or("(invalid name)");
        // Logged as is: the platform log escapes control characters, and diff-run.sh
        // matches the bare name against bathyal-allow-stub lines.
        self.not_implemented(format_args!("guest {name}"))
    }

    /// BathyalCopyMemory(Destination, Source, Length): see `abi::NT_BATHYAL_COPY_MEMORY`.
    fn copy_memory(&self, dst: u64, src: u64, len: u64) -> Result<(), NTSTATUS> {
        let len = usize::try_from(len).ok().filter(|&n| n <= abi::COPY_MEMORY_LIMIT).ok_or(STATUS_INVALID_PARAMETER)?;
        let bytes = guest::read_bytes(self.platform, src, len)?;
        guest::write_bytes(self.platform, dst, &bytes)
    }

    /// NtTerminateProcess(ProcessHandle, ExitStatus)
    fn terminate_process(&mut self, process: u64, status: u32) -> NTSTATUS {
        match process {
            CURRENT_PROCESS => self.exit(status),
            // A null handle ends every other thread of the current process. Bathyal
            // leaves them running: ending the process next ends them all.
            0 => STATUS_SUCCESS,
            _ => self.not_implemented(format_args!("NtTerminateProcess on handle {process:#x}")),
        }
    }

    /// NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
    /// Length, ByteOffset, Key)
    fn write_file(&mut self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (handle, event, apc, iosb, buffer, length, offset) = (f.arg(0), f.arg(1), f.arg(2), f.arg(4), f.arg(5), f.arg(6) as u32, f.arg(7));
        if event != 0 || apc != 0 {
            return self.not_implemented(format_args!("NtWriteFile with event or APC"));
        }
        let object = self.handles.get(handle);
        if iosb == 0 || (buffer == 0 && length != 0) {
            return if object.is_some() { STATUS_INVALID_PARAMETER } else { STATUS_INVALID_HANDLE };
        }
        let stream = match object {
            Some(Object::Std(stream)) if offset == 0 => stream,
            Some(Object::Std(_)) => return self.not_implemented(format_args!("NtWriteFile to a standard stream with a byte offset")),
            Some(Object::File(file)) => {
                // Windows fails a file write from an unreadable buffer with
                // ERROR_INVALID_USER_BUFFER, not ERROR_NOACCESS (bad_pointers capture).
                let read = guest::read_bytes(self.platform, buffer, length as usize)
                    .map_err(|_| STATUS_INVALID_USER_BUFFER)
                    .and_then(|b| Ok((b, self.byte_offset(offset)?)));
                return match read {
                    Ok((bytes, at)) => self.write_file_object(&file, &bytes, at, iosb),
                    Err(status) => status,
                };
            }
            Some(_) => return STATUS_OBJECT_TYPE_MISMATCH,
            None => return STATUS_INVALID_HANDLE,
        };
        let bytes = match guest::read_bytes(self.platform, buffer, length as usize) {
            Ok(b) => b,
            Err(status) => return status,
        };
        let (status, written) = match self.platform.write_std(stream, &bytes) {
            Ok(n) => (STATUS_SUCCESS, n),
            Err(e) => {
                self.platform.log(format_args!("NtWriteFile to {stream:?} failed: {e}"));
                (windows_sys::Win32::Foundation::STATUS_UNEXPECTED_IO_ERROR, 0)
            }
        };
        complete(self.platform, iosb, status, written)
    }

    /// NtReadFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer,
    /// Length, ByteOffset, Key). Files and standard input. At the end of standard
    /// input the status is STATUS_END_OF_FILE, as for a file; Windows reports
    /// STATUS_PIPE_BROKEN when that input is a pipe.
    fn read_file(&mut self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (handle, event, apc, iosb, buffer, length, offset) = (f.arg(0), f.arg(1), f.arg(2), f.arg(4), f.arg(5), f.arg(6) as u32, f.arg(7));
        if event != 0 || apc != 0 {
            return self.not_implemented(format_args!("NtReadFile with event or APC"));
        }
        let file = match self.handles.get(handle) {
            Some(Object::File(file)) => file,
            Some(Object::Std(stream)) if iosb != 0 && (buffer != 0 || length == 0) => {
                if offset != 0 {
                    return self.not_implemented(format_args!("NtReadFile from a standard stream with a byte offset"));
                }
                if stream == StdStream::Input && self.platform.std_is_console(stream) {
                    let bytes = match self.console_read_bytes(length as usize) {
                        Ok(bytes) => bytes,
                        Err(status) => return status,
                    };
                    if let Err(status) = guest::write_bytes(self.platform, buffer, &bytes) {
                        return status;
                    }
                    return complete(self.platform, iosb, STATUS_SUCCESS, bytes.len());
                }
                let mut buf = alloc::vec![0; length as usize];
                let (status, read) = match self.platform.read_std(stream, &mut buf) {
                    Ok(0) if length != 0 => (windows_sys::Win32::Foundation::STATUS_END_OF_FILE, 0),
                    Ok(n) => (STATUS_SUCCESS, n),
                    Err(e) => {
                        self.platform.log(format_args!("read_std: {e}"));
                        (windows_sys::Win32::Foundation::STATUS_UNEXPECTED_IO_ERROR, 0)
                    }
                };
                if let Err(status) = guest::write_bytes(self.platform, buffer, &buf[..read]) {
                    return status;
                }
                return complete(self.platform, iosb, status, read);
            }
            Some(Object::Std(_)) => return STATUS_INVALID_PARAMETER,
            Some(_) => return STATUS_OBJECT_TYPE_MISMATCH,
            None => return STATUS_INVALID_HANDLE,
        };
        if iosb == 0 || (buffer == 0 && length != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        match self.byte_offset(offset) {
            Ok(at) => self.read_file_object(&file, buffer, length as usize, at, iosb),
            Err(status) => status,
        }
    }

    /// NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
    /// IoControlCode, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength)
    fn device_io_control(&mut self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (handle, iosb, code, input, input_len) = (f.arg(0), f.arg(4), f.arg(5) as u32, f.arg(6), f.arg(7) as u32);
        let Some(Object::Std(stream)) = self.handles.get(handle) else {
            return STATUS_INVALID_HANDLE;
        };
        let console = self.platform.std_is_console(stream);
        if code != abi::IOCTL_BATHYAL_CONSOLE_WRITE {
            return match self.console_control(stream, console, code, f) {
                Ok(written) => complete(self.platform, iosb, STATUS_SUCCESS, written),
                Err(status) => status,
            };
        }
        // Observed on Windows: console writes to a file or pipe fail with
        // ERROR_INVALID_FUNCTION, which is STATUS_INVALID_DEVICE_REQUEST, and writes
        // to a console's input with ERROR_INVALID_HANDLE.
        if !console {
            return STATUS_INVALID_DEVICE_REQUEST;
        }
        if stream == StdStream::Input {
            return STATUS_INVALID_HANDLE;
        }
        if iosb == 0 || input_len % 2 != 0 || (input == 0 && input_len != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        let units = match guest::read_u16s(self.platform, input, input_len as usize / 2) {
            Ok(u) => u,
            Err(status) => return status,
        };
        let mut utf8 = alloc::string::String::with_capacity(units.len());
        utf8.extend(char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)));
        let status = match self.platform.write_std(stream, utf8.as_bytes()) {
            Ok(_) => STATUS_SUCCESS,
            Err(e) => {
                self.platform.log(format_args!("console write to {stream:?} failed: {e}"));
                windows_sys::Win32::Foundation::STATUS_UNEXPECTED_IO_ERROR
            }
        };
        let consumed = if status == STATUS_SUCCESS { input_len as usize } else { 0 };
        complete(self.platform, iosb, status, consumed)
    }
}

/// The one console a process has, when its standard streams are on a terminal.
struct Console {
    input_mode: u32,
    /// Output and error are the same screen, so they share a mode.
    screen_mode: u32,
    /// Typed text that no read has taken yet.
    typed: VecDeque<u16>,
}

impl Default for Console {
    /// The modes a console starts with on Windows 11 (observed, tests/programs/console.c).
    fn default() -> Self {
        Self { input_mode: 0x1f7, screen_mode: 7, typed: VecDeque::new() }
    }
}

/// What ends the input when it is typed at the start of a line (Ctrl+Z).
const END_OF_INPUT: u16 = 0x1a;

impl<P: Platform> Nt<P> {
    /// The console requests other than writing. Returns the output's size in bytes.
    /// The wrong kind of handle fails as observed on Windows.
    fn console_control(&mut self, stream: StdStream, console: bool, code: u32, f: &dyn SyscallFrame) -> Result<usize, NTSTATUS> {
        let (input, input_len, output, output_len) = (f.arg(6), f.arg(7) as u32, f.arg(8), f.arg(9) as u32);
        let is_input = stream == StdStream::Input;
        match code {
            abi::IOCTL_BATHYAL_CONSOLE_GET_MODE if output_len == 4 => {
                if !console {
                    return Err(STATUS_INVALID_HANDLE);
                }
                let mode = if is_input { self.console.input_mode } else { self.console.screen_mode };
                guest::write(self.platform, output, mode)?;
                Ok(4)
            }
            abi::IOCTL_BATHYAL_CONSOLE_SET_MODE if input_len == 4 => {
                if !console {
                    return Err(STATUS_INVALID_HANDLE);
                }
                let mode: u32 = guest::read(self.platform, input)?;
                if is_input { self.set_input_mode(mode)? } else { self.set_screen_mode(mode)? }
                Ok(0)
            }
            abi::IOCTL_BATHYAL_CONSOLE_READ if output_len % 2 == 0 => {
                if !console {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if !is_input {
                    return Err(STATUS_INVALID_HANDLE);
                }
                let text = self.console_read(output_len as usize / 2)?;
                let bytes: Vec<u8> = text.iter().flat_map(|u| u.to_le_bytes()).collect();
                // A read of nothing may come without a buffer.
                if !bytes.is_empty() {
                    guest::write_bytes(self.platform, output, &bytes)?;
                }
                Ok(bytes.len())
            }
            abi::IOCTL_BATHYAL_CONSOLE_SIZE if output_len == 4 => {
                if !console || is_input {
                    return Err(STATUS_INVALID_HANDLE);
                }
                let (columns, rows) = self.platform.console_size().unwrap_or((80, 25));
                guest::write(self.platform, output, [columns, rows])?;
                Ok(4)
            }
            _ => Err(self.not_implemented(format_args!("NtDeviceIoControlFile code {code:#x}"))),
        }
    }

    fn set_input_mode(&mut self, mode: u32) -> Result<(), NTSTATUS> {
        use windows_sys::Win32::System::Console::{ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT};
        // The terminal edits, echoes and ends lines, so they cannot be turned off yet.
        let line = ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT;
        if mode & line != line {
            return Err(self.not_implemented(format_args!("console input mode {mode:#x}")));
        }
        // ENABLE_VIRTUAL_TERMINAL_INPUT is the highest documented bit.
        if mode & !0x3ff != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.console.input_mode = mode;
        Ok(())
    }

    /// Kept and reported. The terminal wraps lines and follows escape sequences
    /// whatever the mode.
    fn set_screen_mode(&mut self, mode: u32) -> Result<(), NTSTATUS> {
        // Observed on Windows: bits above DISABLE_NEWLINE_AUTO_RETURN and
        // ENABLE_LVB_GRID_WORLDWIDE are refused.
        if mode & !0x1f != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.console.screen_mode = mode;
        Ok(())
    }

    /// Up to `max` units of typed text, from one line at most. A line ends in CR LF.
    /// The terminal's end of input (Ctrl+D) reads as a typed Ctrl+Z.
    fn console_read(&mut self, max: usize) -> Result<Vec<u16>, NTSTATUS> {
        if max != 0 && self.console.typed.is_empty() {
            // Longer than any line a Linux terminal hands over (4096 bytes).
            let mut line = [0; 4097];
            let n = self.platform.read_std(StdStream::Input, &mut line).map_err(|e| {
                self.platform.log(format_args!("console read: {e}"));
                windows_sys::Win32::Foundation::STATUS_UNEXPECTED_IO_ERROR
            })?;
            let typed = &mut self.console.typed;
            if n == 0 {
                typed.extend([END_OF_INPUT, 0x0d, 0x0a]);
            }
            for unit in alloc::string::String::from_utf8_lossy(&line[..n]).encode_utf16() {
                if unit == 0x0a {
                    typed.push_back(0x0d);
                }
                typed.push_back(unit);
            }
        }
        let n = max.min(self.console.typed.len());
        Ok(self.console.typed.drain(..n).collect())
    }

    /// Typed text as NtReadFile gives it: bytes, and none for a line that starts with
    /// Ctrl+Z.
    fn console_read_bytes(&mut self, max: usize) -> Result<Vec<u8>, NTSTATUS> {
        let text = self.console_read(max)?;
        if text.first() == Some(&END_OF_INPUT) {
            self.console.typed.clear();
            return Ok(Vec::new());
        }
        if text.iter().any(|&u| u >= 0x80) {
            self.not_implemented(format_args!("NtReadFile of non-ASCII text from a console"));
        }
        Ok(text.iter().map(|&u| if u < 0x80 { u as u8 } else { b'?' }).collect())
    }
}

impl<P: Platform> Nt<P> {
    /// Turn the fault into a Windows exception and hand it to guest ntdll.
    pub fn fault(&mut self, fault: &GuestFault, regs: &mut GuestContext) {
        let Some(record) = exception::fault_record(fault, regs) else {
            self.platform.log(format_args!("guest fault {:?} at {:#x}: no Windows exception for it", fault.kind, fault.pc));
            self.unhandled(STATUS_UNHANDLED_EXCEPTION, fault.pc, "untranslated fault");
        };
        let stack = match self.current_thread() {
            Some(t) if self.dispatcher != 0 => exception::Stack { limit: t.stack_limit, base: t.stack_base },
            _ => self.unhandled(record.ExceptionCode, fault.pc, "before exception dispatch was set up"),
        };
        if exception::deliver(self.platform, &record, regs, self.dispatcher, stack, fault.compat).is_err() {
            self.unhandled(record.ExceptionCode, fault.pc, "no stack left to dispatch it");
        }
    }

    pub fn syscall(&mut self, f: &mut dyn SyscallFrame) -> NTSTATUS {
        match f.number() {
            abi::NT_TERMINATE_PROCESS => self.terminate_process(f.arg(0), f.arg(1) as u32),
            abi::NT_WRITE_FILE => self.write_file(f),
            abi::NT_DEVICE_IO_CONTROL_FILE => self.device_io_control(f),
            abi::NT_ALLOCATE_VIRTUAL_MEMORY => status(self.allocate_virtual_memory(f)),
            abi::NT_FREE_VIRTUAL_MEMORY => status(self.free_virtual_memory(f)),
            abi::NT_PROTECT_VIRTUAL_MEMORY => status(self.protect_virtual_memory(f)),
            abi::NT_QUERY_VIRTUAL_MEMORY => status(self.query_virtual_memory(f)),
            abi::NT_CONTINUE => self.continue_(f),
            abi::NT_RAISE_EXCEPTION => self.raise_exception(f),
            abi::NT_TERMINATE_THREAD => self.terminate_thread(f),
            abi::NT_CLOSE => self.close(f.arg(0)),
            abi::NT_QUERY_INFORMATION_THREAD => status(self.query_information_thread(f)),
            abi::NT_BATHYAL_CREATE_THREAD => status(self.create_thread(f)),
            abi::NT_CREATE_EVENT => status(self.create_event(f)),
            abi::NT_CREATE_FILE => status(self.create_file(f)),
            abi::NT_OPEN_FILE => status(self.open_file(f)),
            abi::NT_READ_FILE => self.read_file(f),
            abi::NT_QUERY_INFORMATION_FILE => status(self.query_information_file(f)),
            abi::NT_SET_INFORMATION_FILE => status(self.set_information_file(f)),
            abi::NT_QUERY_DIRECTORY_FILE => status(self.query_directory_file(f)),
            abi::NT_DELETE_FILE => status(self.delete_file(f)),
            abi::NT_QUERY_SYSTEM_TIME => self.query_system_time(f),
            abi::NT_QUERY_PERFORMANCE_COUNTER => self.query_performance_counter(f),
            abi::NT_QUERY_SYSTEM_INFORMATION => self.query_system_information(f),
            abi::NT_QUERY_INFORMATION_PROCESS => status(self.query_information_process(f)),
            abi::NT_BATHYAL_QUERY_TIME_ZONE => self.query_time_zone(f),
            abi::NT_FLUSH_BUFFERS_FILE => status(self.flush_buffers_file(f)),
            abi::NT_UNLOCK_FILE => status(self.unlock_file(f)),
            abi::NT_QUERY_VOLUME_INFORMATION_FILE => status(self.query_volume_information_file(f)),
            abi::NT_SET_EVENT => status(self.set_event(f, true)),
            abi::NT_RESET_EVENT => status(self.set_event(f, false)),
            abi::NT_CREATE_MUTANT => status(self.create_mutant(f)),
            abi::NT_RELEASE_MUTANT => status(self.release_mutant(f)),
            abi::NT_CREATE_SEMAPHORE => status(self.create_semaphore(f)),
            abi::NT_RELEASE_SEMAPHORE => status(self.release_semaphore(f)),
            abi::NT_BATHYAL_NOT_IMPLEMENTED => self.guest_not_implemented(f.arg(0), f.arg(1) as usize),
            abi::NT_BATHYAL_COPY_MEMORY => status(self.copy_memory(f.arg(0), f.arg(1), f.arg(2))),
            n => self.not_implemented(format_args!("system call {n:#x}")),
        }
    }
}

/// What every guest thread calls into: the process state behind a lock, plus the
/// calls that block, which must not hold it.
pub struct Shared<P: Platform + 'static> {
    platform: &'static P,
    nt: Lock<Nt<P>>,
    /// The process state's unlock count (see `Nt::signal_unlock`).
    unlocks: Arc<AtomicU32>,
}

impl<P: Platform> Shared<P> {
    pub fn new(platform: &'static P, nt: Nt<P>) -> Self {
        Self { platform, unlocks: nt.unlocks.clone(), nt: Lock::new(nt) }
    }

    pub(crate) fn platform(&self) -> &'static P {
        self.platform
    }

    fn not_implemented(&self, what: core::fmt::Arguments<'_>) -> NTSTATUS {
        self.platform.log(format_args!("{what}: STATUS_NOT_IMPLEMENTED"));
        STATUS_NOT_IMPLEMENTED
    }

    /// When a wait with an NT timeout ends, on the monotonic clock: `None` for no
    /// limit (a null pointer). Negative intervals are relative, in 100 ns units;
    /// absolute times are not supported yet.
    fn deadline(&self, timeout: u64) -> Result<Option<u64>, NTSTATUS> {
        if timeout == 0 {
            return Ok(None);
        }
        let interval: i64 = guest::read(self.platform, timeout)?;
        if interval > 0 {
            return Err(self.not_implemented(format_args!("wait with an absolute timeout")));
        }
        let ns = (interval as i128).unsigned_abs().saturating_mul(100).min(u128::from(u64::MAX)) as u64;
        Ok(Some(self.platform.monotonic_ns().saturating_add(ns)))
    }

    /// Nanoseconds left before `deadline`, or `None` once it has passed. `Some(None)`
    /// means no limit.
    fn remaining(&self, deadline: Option<u64>) -> Option<Option<u64>> {
        match deadline {
            None => Some(None),
            Some(d) => d.checked_sub(self.platform.monotonic_ns()).filter(|&ns| ns > 0).map(Some),
        }
    }

    /// Wait for any or all of `handles`. Alertable waits behave as plain ones:
    /// Bathyal queues no APCs yet.
    fn wait(&self, handles: &[u64], all: bool, timeout: u64) -> NTSTATUS {
        let mut objects = Vec::with_capacity(handles.len());
        {
            let nt = self.nt.lock(self.platform);
            for &h in handles {
                match nt.handles.get(h) {
                    Some(Object::Std(_) | Object::File(_) | Object::Directory(_)) => {
                        return self.not_implemented(format_args!("waiting on a file or standard stream"))
                    }
                    Some(o) => objects.push(o),
                    None => return STATUS_INVALID_HANDLE,
                }
            }
        }
        let deadline = match self.deadline(timeout) {
            Ok(d) => d,
            Err(status) => return status,
        };
        let waiter = {
            let mut nt = self.nt.lock(self.platform);
            if let Some(status) = nt.try_wait(&objects, all) {
                return status;
            }
            if self.remaining(deadline).is_none() {
                return STATUS_TIMEOUT;
            }
            let thread = nt.current_id();
            nt.waits.add(objects, all, thread)
        };
        loop {
            // Whoever satisfied the wait already took the objects for this thread.
            if let Some(status) = waiter.status() {
                return status;
            }
            if let Some(remaining) = self.remaining(deadline) {
                self.platform.wait(&waiter.done, 0, remaining);
                continue;
            }
            let mut nt = self.nt.lock(self.platform);
            // A signal may have satisfied the wait since the check above; its objects
            // must not be lost to a timeout.
            return waiter.status().unwrap_or_else(|| {
                nt.waits.remove(&waiter);
                STATUS_TIMEOUT
            });
        }
    }

    /// NtWaitForSingleObject(Handle, Alertable, *Timeout)
    fn wait_for_single_object(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        self.wait(&[f.arg(0)], false, f.arg(2))
    }

    /// NtWaitForMultipleObjects(Count, *Handles, WaitType, Alertable, *Timeout).
    /// WaitType 0 waits for all, 1 for any.
    fn wait_for_multiple_objects(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (count, handles, wait_type, timeout) = (f.arg(0) as usize, f.arg(1), f.arg(2), f.arg(4));
        if count == 0 || count > abi::MAXIMUM_WAIT_OBJECTS || handles == 0 || wait_type > 1 {
            return STATUS_INVALID_PARAMETER;
        }
        let list = match guest::read_bytes(self.platform, handles, count * 8) {
            Ok(bytes) => bytes.as_chunks::<8>().0.iter().map(|&c| u64::from_le_bytes(c)).collect::<Vec<u64>>(),
            Err(status) => return status,
        };
        self.wait(&list, wait_type == 0, timeout)
    }

    /// NtDelayExecution(Alertable, *DelayInterval). A zero interval gives up the
    /// processor.
    fn delay_execution(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        if f.arg(1) == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let deadline = match self.deadline(f.arg(1)) {
            Ok(d) => d,
            Err(status) => return status,
        };
        match self.remaining(deadline) {
            Some(Some(ns)) => self.platform.sleep(ns),
            _ => self.platform.sleep(0),
        }
        STATUS_SUCCESS
    }

    /// NtLockFile: try under the lock; when the range is taken and the caller may
    /// wait, wait for the next unlock or close anywhere and try again.
    fn lock_file(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let fail_now = f.arg(8) as u8 != 0;
        loop {
            let seen = {
                let mut nt = self.nt.lock(self.platform);
                match nt.lock_file(f) {
                    Err(STATUS_LOCK_NOT_GRANTED) if !fail_now => {}
                    result => return status(result),
                }
                // Read under the lock: an unlock bumps it before waking.
                self.unlocks.load(Ordering::Acquire)
            };
            self.platform.wait(&self.unlocks, seen, None);
        }
    }

    /// BathyalWaitOnAddress(Address, Expected, *Timeout)
    fn wait_on_address(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (address, expected, timeout) = (f.arg(0), f.arg(1) as u32, f.arg(2));
        if address == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if address % 4 != 0 {
            return STATUS_DATATYPE_MISALIGNMENT;
        }
        let deadline = match self.deadline(timeout) {
            Ok(d) => d,
            Err(status) => return status,
        };
        match guest::read::<u32, _>(self.platform, address) {
            Ok(value) if value != expected => return STATUS_SUCCESS,
            Ok(_) => {}
            Err(status) => return status,
        }
        // SAFETY: an aligned guest address, readable just above. If the guest frees
        // it meanwhile, the futex wait fails with EFAULT; nothing reads through it.
        let word = unsafe { &*(address as *const AtomicU32) };
        match self.remaining(deadline) {
            Some(remaining) if self.platform.wait(word, expected, remaining) => STATUS_SUCCESS,
            _ => STATUS_TIMEOUT,
        }
    }

    /// BathyalWakeAddress(Address, Count)
    fn wake_address(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (address, count) = (f.arg(0), f.arg(1) as u32);
        if address == 0 || address % 4 != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: an aligned guest address; see the module note on validation.
        self.platform.wake(unsafe { &*(address as *const AtomicU32) }, count);
        STATUS_SUCCESS
    }
}

impl<P: Platform> GuestHandler for Shared<P> {
    fn fault(&self, fault: &GuestFault, regs: &mut GuestContext) {
        self.nt.lock(self.platform).fault(fault, regs);
    }

    fn syscall(&self, f: &mut dyn SyscallFrame) -> u64 {
        let status = match f.number() {
            abi::NT_WAIT_FOR_SINGLE_OBJECT => self.wait_for_single_object(f),
            abi::NT_WAIT_FOR_MULTIPLE_OBJECTS => self.wait_for_multiple_objects(f),
            abi::NT_DELAY_EXECUTION => self.delay_execution(f),
            abi::NT_BATHYAL_WAIT_ON_ADDRESS => self.wait_on_address(f),
            abi::NT_BATHYAL_WAKE_ADDRESS => self.wake_address(f),
            abi::NT_LOCK_FILE => self.lock_file(f),
            abi::NT_BATHYAL_WINDOW_SHOW => self.window_show(f),
            abi::NT_BATHYAL_WINDOW_PRESENT => self.window_present(f),
            abi::NT_BATHYAL_WINDOW_DESTROY => self.window_destroy(f),
            abi::NT_BATHYAL_INPUT_POLL => self.input_poll(f),
            _ => self.nt.lock(self.platform).syscall(f),
        };
        // NTSTATUS is 32 bits; the guest reads eax.
        status as u32 as u64
    }
}


impl<P: Platform> Nt<P> {
    /// An I/O call's ByteOffset: `None` for none, or for "use the file pointer"
    /// (FILE_USE_FILE_POINTER_POSITION, -2 in its high part).
    pub(crate) fn byte_offset(&self, offset: u64) -> Result<Option<u64>, NTSTATUS> {
        if offset == 0 {
            return Ok(None);
        }
        let value: i64 = guest::read(self.platform, offset)?;
        Ok(u64::try_from(value).ok())
    }
}

fn status(result: Result<(), NTSTATUS>) -> NTSTATUS {
    result.err().unwrap_or(STATUS_SUCCESS)
}

#[cfg(test)]
pub(crate) fn tests_status(result: Result<(), NTSTATUS>) -> NTSTATUS {
    status(result)
}

/// Complete an I/O status block with success and no information, if there is one.
pub(crate) fn complete_ok<P: Platform + ?Sized>(platform: &P, iosb: u64) -> Result<(), NTSTATUS> {
    if iosb == 0 {
        return Ok(());
    }
    match complete(platform, iosb, STATUS_SUCCESS, 0) {
        STATUS_SUCCESS => Ok(()),
        status => Err(status),
    }
}

/// Fill in the I/O status block at `iosb` and return `status`, or
/// STATUS_ACCESS_VIOLATION if the block is not writable.
pub(crate) fn complete<P: Platform + ?Sized>(platform: &P, iosb: u64, status: NTSTATUS, information: usize) -> NTSTATUS {
    // SAFETY: plain data; all-zero is valid.
    let mut block: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
    block.Anonymous.Status = status;
    block.Information = information;
    match guest::write(platform, iosb, block) {
        Ok(()) => status,
        Err(e) => e,
    }
}

/// Where `thread` starts: `entry(arg0, arg1)` on the stack at `sp`, in the thread's
/// mode. A 32-bit thread takes its arguments on the stack.
pub fn thread_entry(thread: &Thread, entry: u64, sp: u64, arg0: u64, arg1: u64) -> GuestEntry {
    if thread.teb32 != 0 {
        // SAFETY: `sp` is the WoW64 stack pointer thread::create returned with `thread`.
        unsafe { thread::set_wow64_arguments(sp, arg0, arg1) };
    }
    GuestEntry { entry, stack_pointer: sp, teb: thread.teb, arg0, arg1, teb32: thread.teb32 }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;

    use platform::{Platform, StdStream};
    use windows_sys::Win32::Foundation::{
        NTSTATUS, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED,
        STATUS_SUCCESS,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    use super::Nt;
    use crate::abi;
    use crate::handles::{Handles, Object};
    use crate::test_support::{Call, MockPlatform};

    /// An Nt with stdin, stdout and stderr at handles 4, 8 and 12.
    fn nt(console: bool) -> (Nt<MockPlatform>, &'static MockPlatform) {
        let platform: &'static MockPlatform = Box::leak(Box::default());
        platform.console.store(console, core::sync::atomic::Ordering::Relaxed);
        let mut handles = Handles::default();
        for s in [StdStream::Input, StdStream::Output, StdStream::Error] {
            handles.insert(Object::Std(s));
        }
        (Nt::new(platform, handles, crate::vm::AddressSpace::new(platform.page_size())), platform)
    }

    fn call(nt: &mut Nt<MockPlatform>, number: u32, args: Vec<u64>) -> NTSTATUS {
        nt.syscall(&mut Call { number, args, ..Call::default() }) as u32 as NTSTATUS
    }

    fn iosb() -> Box<IO_STATUS_BLOCK> {
        Box::new(IO_STATUS_BLOCK { Anonymous: unsafe { core::mem::zeroed() }, Information: 0xdead })
    }

    fn write_file(nt: &mut Nt<MockPlatform>, handle: u64, iosb: &mut IO_STATUS_BLOCK, data: &[u8]) -> NTSTATUS {
        let args = vec![handle, 0, 0, 0, iosb as *mut _ as u64, data.as_ptr() as u64, data.len() as u64, 0, 0];
        call(nt, abi::NT_WRITE_FILE, args)
    }

    fn console_write(nt: &mut Nt<MockPlatform>, handle: u64, iosb: &mut IO_STATUS_BLOCK, text: &[u16]) -> NTSTATUS {
        let args = vec![handle, 0, 0, 0, iosb as *mut _ as u64, abi::IOCTL_BATHYAL_CONSOLE_WRITE as u64, text.as_ptr() as u64, 2 * text.len() as u64, 0, 0];
        call(nt, abi::NT_DEVICE_IO_CONTROL_FILE, args)
    }

    #[test]
    fn write_file_writes_bytes_and_fills_the_status_block() {
        let (mut nt, platform) = nt(false);
        let mut io = iosb();
        assert_eq!(write_file(&mut nt, 8, &mut io, b"hi"), STATUS_SUCCESS);
        assert_eq!(io.Information, 2);
        assert_eq!(unsafe { io.Anonymous.Status }, STATUS_SUCCESS);
        assert_eq!(*platform.written.borrow(), vec![(StdStream::Output, b"hi".to_vec())]);
    }

    #[test]
    fn write_file_on_bad_handles_is_invalid_handle() {
        let (mut nt, platform) = nt(false);
        for handle in [0, 2, 16, 0x1234, u64::MAX] {
            assert_eq!(write_file(&mut nt, handle, &mut iosb(), b"x"), STATUS_INVALID_HANDLE, "handle {handle:#x}");
        }
        assert!(platform.written.borrow().is_empty());
    }

    #[test]
    fn write_file_without_status_block_is_invalid_parameter() {
        let (mut nt, _) = nt(false);
        let args = vec![8, 0, 0, 0, 0, b"x".as_ptr() as u64, 1, 0, 0];
        assert_eq!(call(&mut nt, abi::NT_WRITE_FILE, args), STATUS_INVALID_PARAMETER);
    }

    #[test]
    fn write_file_with_byte_offset_is_logged_not_implemented() {
        let (mut nt, platform) = nt(false);
        let offset = 0i64;
        let mut io = iosb();
        let args = vec![8, 0, 0, 0, &mut *io as *mut _ as u64, b"x".as_ptr() as u64, 1, &offset as *const _ as u64, 0];
        assert_eq!(call(&mut nt, abi::NT_WRITE_FILE, args), STATUS_NOT_IMPLEMENTED);
        assert!(platform.logs.borrow()[0].contains("STATUS_NOT_IMPLEMENTED"));
    }

    #[test]
    fn console_write_to_a_pipe_is_invalid_device_request() {
        let (mut nt, platform) = nt(false);
        let text: Vec<u16> = "x".encode_utf16().collect();
        assert_eq!(console_write(&mut nt, 8, &mut iosb(), &text), STATUS_INVALID_DEVICE_REQUEST);
        assert!(platform.written.borrow().is_empty());
    }

    #[test]
    fn console_write_converts_utf16_to_utf8() {
        let (mut nt, platform) = nt(true);
        let text: Vec<u16> = "h\u{e9}\u{1f600}".encode_utf16().collect();
        let mut io = iosb();
        assert_eq!(console_write(&mut nt, 12, &mut io, &text), STATUS_SUCCESS);
        assert_eq!(io.Information, 2 * text.len());
        assert_eq!(*platform.written.borrow(), vec![(StdStream::Error, "h\u{e9}\u{1f600}".as_bytes().to_vec())]);
    }

    #[test]
    fn console_write_replaces_unpaired_surrogates() {
        let (mut nt, platform) = nt(true);
        assert_eq!(console_write(&mut nt, 8, &mut iosb(), &[0xd800, b'a' as u16]), STATUS_SUCCESS);
        assert_eq!(platform.written.borrow()[0].1, "\u{fffd}a".as_bytes());
    }

    #[test]
    fn console_write_to_the_console_input_is_invalid_handle() {
        let (mut nt, _) = nt(true);
        assert_eq!(console_write(&mut nt, 4, &mut iosb(), &[b'a' as u16]), STATUS_INVALID_HANDLE);
    }

    fn console_read(nt: &mut Nt<MockPlatform>, units: usize) -> String {
        let mut io = iosb();
        let mut text = vec![0u16; units];
        let args = vec![4, 0, 0, 0, &mut *io as *mut _ as u64, abi::IOCTL_BATHYAL_CONSOLE_READ as u64, 0, 0, text.as_mut_ptr() as u64, 2 * units as u64];
        assert_eq!(call(nt, abi::NT_DEVICE_IO_CONTROL_FILE, args), STATUS_SUCCESS);
        String::from_utf16(&text[..io.Information / 2]).unwrap()
    }

    #[test]
    fn typed_lines_end_in_cr_lf_and_keep_what_does_not_fit() {
        let (mut nt, platform) = nt(true);
        platform.stdin.borrow_mut().extend_from_slice("h\u{e9}\u{20ac}\n".as_bytes());
        assert_eq!(console_read(&mut nt, 0), "");
        assert_eq!(console_read(&mut nt, 2), "h\u{e9}");
        assert_eq!(console_read(&mut nt, 64), "\u{20ac}\r\n");
        assert_eq!(console_read(&mut nt, 64), "\u{1a}\r\n", "the end of input is a typed Ctrl+Z");
    }

    #[test]
    fn unknown_control_code_and_unknown_call_are_logged_not_implemented() {
        let (mut nt, platform) = nt(true);
        let mut io = iosb();
        let args = vec![8, 0, 0, 0, &mut *io as *mut _ as u64, 0x1234, 0, 0, 0, 0];
        assert_eq!(call(&mut nt, abi::NT_DEVICE_IO_CONTROL_FILE, args), STATUS_NOT_IMPLEMENTED);
        assert_eq!(call(&mut nt, 0x7777, vec![]), STATUS_NOT_IMPLEMENTED);
        let logs = platform.logs.borrow();
        assert_eq!(logs.len(), 2);
        assert!(logs[1].contains("0x7777"));
    }

    #[test]
    fn terminate_with_null_handle_returns_while_one_thread_runs() {
        let (mut nt, _) = nt(false);
        assert_eq!(call(&mut nt, abi::NT_TERMINATE_PROCESS, vec![0, 5]), STATUS_SUCCESS);
    }

    #[test]
    #[should_panic(expected = "exit(305419896)")]
    fn terminate_current_process_exits_with_the_full_code() {
        let (mut nt, _) = nt(false);
        call(&mut nt, abi::NT_TERMINATE_PROCESS, vec![u64::MAX, 0x1234_5678]);
    }

    #[test]
    fn continue_resumes_with_the_given_context() {
        let (mut nt, _) = nt(false);
        let mut regs = platform::GuestContext::default();
        regs.gpr[platform::GuestContext::RSP] = 0x8000;
        let mut context = crate::exception::to_windows(&regs);
        (context.Rip, context.Rsp, context.Rbx) = (0x1234, 0x9000, 7);
        let mut call = Call { number: abi::NT_CONTINUE, args: vec![&context as *const _ as u64, 0], regs, ..Call::default() };
        nt.syscall(&mut call);
        let resumed = call.resumed.expect("NtContinue replaces the registers");
        assert_eq!((resumed.rip, resumed.gpr[platform::GuestContext::RSP], resumed.gpr[3]), (0x1234, 0x9000, 7));
    }

    #[test]
    #[should_panic(expected = "exit(3221225477)")]
    fn second_chance_exception_exits_with_its_code() {
        let (mut nt, _) = nt(false);
        let mut record: windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_RECORD = unsafe { core::mem::zeroed() };
        record.ExceptionCode = windows_sys::Win32::Foundation::STATUS_ACCESS_VIOLATION;
        let context = crate::exception::to_windows(&platform::GuestContext::default());
        call(&mut nt, abi::NT_RAISE_EXCEPTION, vec![&record as *const _ as u64, &context as *const _ as u64, 0]);
    }

    mod threads {
        use alloc::boxed::Box;
        use alloc::vec;
        use alloc::vec::Vec;
        use core::sync::atomic::Ordering;

        use platform::GuestHandler;
        use windows_sys::Win32::Foundation::{
            NTSTATUS, STATUS_INVALID_HANDLE, STATUS_PENDING, STATUS_SUCCESS, STATUS_TIMEOUT, STATUS_WAIT_0,
        };

        use super::nt;
        use crate::abi;
        use crate::syscalls::{Shared, ThreadSetup};
        use crate::test_support::{Call, MockPlatform};

        const THREAD_START: u64 = 0x5000;

        fn shared() -> (&'static Shared<MockPlatform>, &'static MockPlatform) {
            let (mut nt, platform) = nt(false);
            nt.set_thread_setup(ThreadSetup { peb: 0x7000, start: THREAD_START, stack_reserve: 0x10000, tls: None, wow64: false });
            (Box::leak(Box::new(Shared::new(platform, nt))), platform)
        }

        fn call(shared: &Shared<MockPlatform>, number: u32, args: Vec<u64>) -> (NTSTATUS, Call) {
            let mut c = Call { number, args, ..Call::default() };
            let status = shared.syscall(&mut c) as u32 as NTSTATUS;
            (status, c)
        }

        /// Create a thread; returns its handle and TEB.
        fn create(shared: &Shared<MockPlatform>, platform: &MockPlatform) -> (u64, u64) {
            let (mut handle, mut id) = (0u64, 0u32);
            let args = vec![0x1234, 0x99, 0, 0, 0, &mut handle as *mut _ as u64, &mut id as *mut _ as u64];
            assert_eq!(call(shared, abi::NT_BATHYAL_CREATE_THREAD, args).0, STATUS_SUCCESS);
            let entry = *platform.spawned.borrow().last().unwrap();
            (handle, entry.teb)
        }

        fn wait(shared: &Shared<MockPlatform>, handle: u64, timeout: Option<i64>) -> NTSTATUS {
            let t = timeout.map(Box::new);
            let ptr = t.as_ref().map_or(0, |b| &**b as *const i64 as u64);
            call(shared, abi::NT_WAIT_FOR_SINGLE_OBJECT, vec![handle, 0, ptr]).0
        }

        fn exit_status(shared: &Shared<MockPlatform>, handle: u64) -> NTSTATUS {
            let mut status = 0u32;
            let args = vec![handle, abi::THREAD_INFO_BATHYAL_EXIT_STATUS as u64, &mut status as *mut _ as u64, 4, 0];
            assert_eq!(call(shared, abi::NT_QUERY_INFORMATION_THREAD, args).0, STATUS_SUCCESS);
            status as NTSTATUS
        }

        #[test]
        fn create_starts_the_thread_in_thread_start_with_its_arguments() {
            let (shared, platform) = shared();
            let (mut handle, mut id) = (0u64, 0u32);
            let args = vec![0x1234, 0x99, 0, 0, 0, &mut handle as *mut _ as u64, &mut id as *mut _ as u64];
            assert_eq!(call(shared, abi::NT_BATHYAL_CREATE_THREAD, args).0, STATUS_SUCCESS);
            let entry = platform.spawned.borrow()[0];
            assert_eq!((entry.entry, entry.arg0, entry.arg1), (THREAD_START, 0x1234, 0x99));
            assert_eq!(entry.stack_pointer % 16, 8);
            // SAFETY: the mock maps real memory.
            unsafe {
                assert_eq!(*(entry.stack_pointer as *const u64), 0, "zero return address");
                let teb = entry.teb as *const u64;
                assert_eq!(*teb.add(6), entry.teb, "NT_TIB.Self");
                assert_eq!(*teb.add(12), 0x7000, "PEB");
                assert_eq!(*teb.add(abi::TEB_CLIENT_ID_SLOT + 1), u64::from(id));
            }
            assert_eq!(handle, 16, "after the three standard handles");
            assert_eq!(u64::from(id), crate::thread::MAIN_THREAD_ID);
            assert_eq!(exit_status(shared, handle), STATUS_PENDING);
        }

        #[test]
        fn waits_time_out_while_the_thread_runs() {
            let (shared, platform) = shared();
            let (handle, _) = create(shared, platform);
            assert_eq!(wait(shared, handle, Some(0)), STATUS_TIMEOUT);
            let before = platform.now.load(Ordering::Relaxed);
            assert_eq!(wait(shared, handle, Some(-200_000)), STATUS_TIMEOUT);
            assert!(platform.now.load(Ordering::Relaxed) - before >= 20_000_000, "waited 20 ms");
        }

        #[test]
        fn an_ended_thread_is_signaled_and_keeps_its_exit_status() {
            let (shared, platform) = shared();
            let (a, a_teb) = create(shared, platform);
            let (_b, _) = create(shared, platform);
            platform.teb.store(a_teb, Ordering::Relaxed);
            let (status, ended) = call(shared, abi::NT_TERMINATE_THREAD, vec![abi::CURRENT_THREAD, 7]);
            assert_eq!(status, STATUS_SUCCESS);
            assert!(ended.ended, "the calling thread ends");
            assert_eq!(wait(shared, a, None), STATUS_WAIT_0);
            assert_eq!(wait(shared, a, Some(0)), STATUS_WAIT_0);
            assert_eq!(exit_status(shared, a), 7);
            assert!(!platform.unmaps.borrow().is_empty(), "its stack and TEB are released");
        }

        #[test]
        #[should_panic(expected = "exit(9)")]
        fn ending_the_last_thread_ends_the_process_with_its_status() {
            let (shared, platform) = shared();
            let (_, teb) = create(shared, platform);
            platform.teb.store(teb, Ordering::Relaxed);
            call(shared, abi::NT_TERMINATE_THREAD, vec![abi::CURRENT_THREAD, 9]);
        }

        #[test]
        fn closed_handles_are_invalid() {
            let (shared, platform) = shared();
            let (handle, _) = create(shared, platform);
            assert_eq!(call(shared, abi::NT_CLOSE, vec![handle]).0, STATUS_SUCCESS);
            assert_eq!(call(shared, abi::NT_CLOSE, vec![handle]).0, STATUS_INVALID_HANDLE);
            assert_eq!(wait(shared, handle, Some(0)), STATUS_INVALID_HANDLE);
            assert_eq!(call(shared, abi::NT_CLOSE, vec![0x1234]).0, STATUS_INVALID_HANDLE);
            for pseudo in [u64::MAX, abi::CURRENT_THREAD] {
                assert_eq!(call(shared, abi::NT_CLOSE, vec![pseudo]).0, STATUS_SUCCESS);
            }
            let (again, _) = create(shared, platform);
            assert_eq!(again, handle, "the freed handle value is reused");
        }

        #[test]
        fn delay_and_address_waits_follow_the_clock() {
            let (shared, platform) = shared();
            let interval = -50_000i64;
            assert_eq!(call(shared, abi::NT_DELAY_EXECUTION, vec![0, &interval as *const _ as u64]).0, STATUS_SUCCESS);
            assert_eq!(platform.now.load(Ordering::Relaxed), 5_000_000);
            let word = Box::new(core::sync::atomic::AtomicU32::new(5));
            let address = &*word as *const _ as u64;
            assert_eq!(call(shared, abi::NT_BATHYAL_WAIT_ON_ADDRESS, vec![address, 4, &interval as *const _ as u64]).0, STATUS_SUCCESS);
            assert_eq!(call(shared, abi::NT_BATHYAL_WAIT_ON_ADDRESS, vec![address, 5, &interval as *const _ as u64]).0, STATUS_TIMEOUT);
        }
    }
}

