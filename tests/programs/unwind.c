// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// RtlCaptureContext, RtlLookupFunctionEntry, RtlVirtualUnwind and RtlUnwindEx,
// which the C runtime in the official sqlite3.exe imports (#128).
//
// x64: outer() calls inner(), both in assembly with their own unwind data, so every
// register and stack address has a known right answer. inner() captures its context
// and walk() unwinds it to outer() and on to main(). Then guarded() calls middle(),
// which calls leave_middle(). RtlUnwindEx takes the thread back to guarded() from a
// frame's exception handler, from plain code, as longjmp does, and from a vectored
// handler and the top-level filter, and each frame's handler reports the calls it
// gets. A handler that raises an exception of its own comes next. Last, a vectored
// handler leaves by restoring registers itself, which the
// system never hears of, and unwinding has to work after that too.
//
// x86 has no function tables, so only RtlCaptureContext exists there.

#include <stdio.h>
#include <windows.h>

__attribute__((used)) CONTEXT captured;

#ifdef _WIN64

extern char inner_return[], outer_return[], guarded_resume[];
ULONG64 inner_rsp, outer_rsp, outer_rbp, guarded_rsp, resumed_rax, resumed_rbx, resumed_rsp;
void outer(void);
void guarded(void);
void leaf(void);

static int leave_mode;

__asm__(
    ".text\n"
    ".globl leaf\n"
    "leaf:\n"
    "    ret\n"
    "    nop\n"

    // Pushes two registers and saves xmm6, then captures with values of its own.
    ".globl inner\n"
    ".def inner; .scl 2; .type 32; .endef\n"
    ".seh_proc inner\n"
    "inner:\n"
    "    pushq %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    pushq %rsi\n"
    "    .seh_pushreg %rsi\n"
    "    subq $56, %rsp\n"
    "    .seh_stackalloc 56\n"
    "    movaps %xmm6, 32(%rsp)\n"
    "    .seh_savexmm %xmm6, 32\n"
    "    .seh_endprologue\n"
    "    movl $0x1b1b, %ebx\n"
    "    movl $0x1515, %esi\n"
    "    movd %ebx, %xmm6\n"
    "    movq %rsp, inner_rsp(%rip)\n"
    "    leaq captured(%rip), %rcx\n"
    "    call RtlCaptureContext\n"
    ".globl inner_return\n"
    "inner_return:\n"
    "    call walk\n"
    "    movaps 32(%rsp), %xmm6\n"
    "    addq $56, %rsp\n"
    "    popq %rsi\n"
    "    popq %rbx\n"
    "    ret\n"
    ".seh_endproc\n"

    // Has a frame register, a large allocation and an exception handler.
    ".globl outer\n"
    ".def outer; .scl 2; .type 32; .endef\n"
    ".seh_proc outer\n"
    ".seh_handler idle_handler, @except\n"
    ".seh_handlerdata\n"
    "    .long 0x5ca1ab1e\n"
    ".text\n"
    "outer:\n"
    "    pushq %rbp\n"
    "    .seh_pushreg %rbp\n"
    "    pushq %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    pushq %rsi\n"
    "    .seh_pushreg %rsi\n"
    "    subq $1024, %rsp\n"
    "    .seh_stackalloc 1024\n"
    "    movaps %xmm6, 1008(%rsp)\n"
    "    .seh_savexmm %xmm6, 1008\n"
    "    leaq 128(%rsp), %rbp\n"
    "    .seh_setframe %rbp, 128\n"
    "    .seh_endprologue\n"
    "    movl $0x0b0b, %ebx\n"
    "    movl $0x0505, %esi\n"
    "    movd %ebx, %xmm6\n"
    "    movq %rsp, outer_rsp(%rip)\n"
    "    movq %rbp, outer_rbp(%rip)\n"
    "    call inner\n"
    ".globl outer_return\n"
    "outer_return:\n"
    "    nop\n"
    "    movaps 1008(%rsp), %xmm6\n"
    "    addq $1024, %rsp\n"
    "    popq %rsi\n"
    "    popq %rbx\n"
    "    popq %rbp\n"
    "    ret\n"
    ".seh_endproc\n"

    ".globl middle\n"
    ".def middle; .scl 2; .type 32; .endef\n"
    ".seh_proc middle\n"
    ".seh_handler middle_handler, @except, @unwind\n"
    ".text\n"
    "middle:\n"
    "    pushq %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    subq $32, %rsp\n"
    "    .seh_stackalloc 32\n"
    "    .seh_endprologue\n"
    "    movl $0xdead, %ebx\n"
    "    call leave_middle\n"
    "    nop\n"
    "    addq $32, %rsp\n"
    "    popq %rbx\n"
    "    ret\n"
    ".seh_endproc\n"

    ".globl guarded\n"
    ".def guarded; .scl 2; .type 32; .endef\n"
    ".seh_proc guarded\n"
    ".seh_handler guarded_handler, @except, @unwind\n"
    ".text\n"
    "guarded:\n"
    "    pushq %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    subq $32, %rsp\n"
    "    .seh_stackalloc 32\n"
    "    .seh_endprologue\n"
    "    movl $0x6b6b, %ebx\n"
    "    movq %rsp, guarded_rsp(%rip)\n"
    "    call middle\n"
    "    movl $1, %eax\n"
    ".globl guarded_resume\n"
    "guarded_resume:\n"
    "    movq %rax, resumed_rax(%rip)\n"
    "    movq %rbx, resumed_rbx(%rip)\n"
    "    movq %rsp, resumed_rsp(%rip)\n"
    "    addq $32, %rsp\n"
    "    popq %rbx\n"
    "    ret\n"
    ".seh_endproc\n");

__attribute__((used)) EXCEPTION_DISPOSITION idle_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    (void)r, (void)frame, (void)c, (void)d;
    return ExceptionContinueSearch;
}

static void show_lookup(const char *label, ULONG64 pc)
{
    ULONG64 image = 0;
    const RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(pc, &image, NULL);
    if (f == NULL) {
        printf("  %s: no entry\n", label);
        return;
    }
    printf("  %s: entry around the pc %d, image is the program %d\n", label,
           pc >= image + f->BeginAddress && pc < image + f->EndAddress, image == (ULONG64)GetModuleHandleW(NULL));
}

// Unwind one frame of `c` and say whether a handler of the asked kind came back.
static ULONG64 unwind(CONTEXT *c, DWORD kind)
{
    ULONG64 image = 0, frame = 0;
    void *data = NULL;
    RUNTIME_FUNCTION *f = RtlLookupFunctionEntry(c->Rip, &image, NULL);
    PEXCEPTION_ROUTINE handler = RtlVirtualUnwind(kind, image, c->Rip, f, c, &data, &frame, NULL);
    printf("  handler of kind %lu: ", kind);
    if (handler == NULL)
        printf("none\n");
    else
        printf("outer's %d, its data %#lx\n", (void *)handler == (void *)idle_handler, *(const DWORD *)data);
    return frame;
}

__attribute__((used)) void walk(void)
{
    printf("captured context\n");
    printf("  flags %#lx, rip after the call %d, rsp %d\n", captured.ContextFlags, captured.Rip == (ULONG64)inner_return,
           captured.Rsp == inner_rsp);
    printf("  rbx %#llx, rsi %#llx, xmm6 %#llx, rcx is the argument %d\n", captured.Rbx, captured.Rsi, captured.Xmm6.Low,
           captured.Rcx == (ULONG64)&captured);
    printf("  cs %#x, ss %#x, mxcsr %#lx\n", captured.SegCs, captured.SegSs, captured.MxCsr);

    printf("function entries\n");
    void *heap = HeapAlloc(GetProcessHeap(), 0, 16);
    show_lookup("inner", captured.Rip);
    show_lookup("a leaf", (ULONG64)leaf);
    show_lookup("heap memory", (ULONG64)heap);
    show_lookup("address 0", 0);
    HeapFree(GetProcessHeap(), 0, heap);

    CONTEXT c = captured;
    printf("unwound to outer\n");
    ULONG64 frame = unwind(&c, UNW_FLAG_EHANDLER);
    printf("  inner's frame %d, rip %d, rsp %d, rbp %d\n", frame == inner_rsp, c.Rip == (ULONG64)outer_return, c.Rsp == outer_rsp,
           c.Rbp == outer_rbp);
    printf("  rbx %#llx, rsi %#llx, xmm6 %#llx\n", c.Rbx, c.Rsi, c.Xmm6.Low);

    CONTEXT again = c;
    printf("unwound to main\n");
    unwind(&again, UNW_FLAG_NHANDLER);
    again = c;
    unwind(&again, UNW_FLAG_UHANDLER);
    frame = unwind(&c, UNW_FLAG_EHANDLER);
    // Above outer's frame: 1024 bytes, three registers and the return address.
    printf("  outer's frame %d, rsp %d\n", frame == outer_rbp - 128, c.Rsp == outer_rsp + 1024 + 3 * 8 + 8);
    show_lookup("main", c.Rip);
}

static void show_call(const char *who, const EXCEPTION_RECORD *r, const DISPATCHER_CONTEXT *d)
{
    printf("  %s handler: code %#lx, flags %#lx, target is guarded %d\n", who, r->ExceptionCode, r->ExceptionFlags,
           d->TargetIp == (ULONG64)guarded_resume);
}

// The same without the flags: Bathyal does not mark nested exceptions.
static void show_nested_call(const char *who, const EXCEPTION_RECORD *r, const DISPATCHER_CONTEXT *d)
{
    printf("  %s handler: code %#lx, unwinding %d, target is guarded %d\n", who, r->ExceptionCode,
           (r->ExceptionFlags & EXCEPTION_UNWINDING) != 0, d->TargetIp == (ULONG64)guarded_resume);
}

__attribute__((used)) EXCEPTION_DISPOSITION middle_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    (void)frame, (void)c;
    if (leave_mode != 6) {
        show_call("middle", r, d);
        return ExceptionContinueSearch;
    }
    show_nested_call("middle", r, d);
    if (!(r->ExceptionFlags & EXCEPTION_UNWINDING) && r->ExceptionCode == 0xe0000010)
        RaiseException(0xe0000013, 0, 0, NULL);
    return ExceptionContinueSearch;
}

__attribute__((used)) EXCEPTION_DISPOSITION guarded_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    if (leave_mode == 6)
        show_nested_call("guarded", r, d);
    else
        show_call("guarded", r, d);
    if (!(r->ExceptionFlags & EXCEPTION_UNWINDING) && leave_mode != 5)
        RtlUnwindEx(frame, guarded_resume, r, (void *)0x77, c, d->HistoryTable);
    return ExceptionContinueSearch;
}

static void *escape[5];

static LONG CALLBACK vectored(EXCEPTION_POINTERS *e)
{
    CONTEXT scratch;
    if (leave_mode == 3)
        RtlUnwindEx((void *)guarded_rsp, guarded_resume, e->ExceptionRecord, (void *)0x33, &scratch, NULL);
    if (leave_mode == 4)
        __builtin_longjmp(escape, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI top_level(EXCEPTION_POINTERS *e)
{
    CONTEXT scratch;
    printf("  top-level filter\n");
    RtlUnwindEx((void *)guarded_rsp, guarded_resume, e->ExceptionRecord, (void *)0x44, &scratch, NULL);
    return EXCEPTION_CONTINUE_SEARCH;
}

static __attribute__((noinline)) void leave_by_longjmp(void)
{
    printf("a vectored handler restores registers itself\n");
    leave_mode = 4;
    if (__builtin_setjmp(escape) == 0)
        RaiseException(0xe0000012, 0, 0, NULL);
    printf("  left\n");
}

// Overwrite the stack the abandoned handler ran on.
static __attribute__((noinline)) void reuse_stack(void)
{
    volatile unsigned char block[16384];
    for (size_t i = 0; i < sizeof(block); i++)
        block[i] = 5;
}

__attribute__((used)) void leave_middle(void)
{
    CONTEXT scratch;
    if (leave_mode == 0 || leave_mode == 3 || leave_mode == 5 || leave_mode == 6) {
        RaiseException(0xe0000010, 0, 0, NULL);
    } else if (leave_mode == 1) {
        RtlUnwindEx((void *)guarded_rsp, guarded_resume, NULL, (void *)0x55, &scratch, NULL);
    } else {
        EXCEPTION_RECORD r = { .ExceptionCode = 0xe0000011 };
        RtlUnwindEx((void *)guarded_rsp, guarded_resume, &r, (void *)0x56, &scratch, NULL);
    }
    printf("  not reached\n");
}

static void leave(const char *label, int mode)
{
    printf("%s\n", label);
    leave_mode = mode;
    guarded();
    printf("  resumed: rax %#llx, rbx %#llx, rsp %d\n", resumed_rax, resumed_rbx, resumed_rsp == guarded_rsp);
}

int main(void)
{
    // Unbuffered, so a crash loses nothing.
    setvbuf(stdout, NULL, _IONBF, 0);
    outer();
    leave("RtlUnwindEx from an exception handler", 0);
    leave("RtlUnwindEx from plain code", 1);
    leave("RtlUnwindEx from plain code with a record", 2);
    void *handler = AddVectoredExceptionHandler(1, vectored);
    leave("RtlUnwindEx from a vectored handler", 3);
    leave("RtlUnwindEx from an exception handler again", 0);
    leave("RtlUnwindEx from plain code again", 1);
    LPTOP_LEVEL_EXCEPTION_FILTER filter = SetUnhandledExceptionFilter(top_level);
    leave("RtlUnwindEx from the top-level filter", 5);
    SetUnhandledExceptionFilter(filter);
    leave("RtlUnwindEx for an exception raised in a handler", 6);
    leave_by_longjmp();
    leave("RtlUnwindEx from plain code after that", 1);
    leave_by_longjmp();
    reuse_stack();
    leave("RtlUnwindEx from an exception handler after that", 0);
    leave_by_longjmp();
    reuse_stack();
    leave("RtlUnwindEx from plain code on a reused stack", 1);
    RemoveVectoredExceptionHandler(handler);
    return 0;
}

#else

extern char inner_return[], outer_return[];
DWORD inner_esp, inner_ebp, outer_ebp;
void outer(void);

// Two functions with ebp frames: which of the two the context describes is the
// question.
__asm__(
    ".text\n"
    ".globl _outer\n"
    "_outer:\n"
    "    pushl %ebp\n"
    "    movl %esp, %ebp\n"
    "    movl %ebp, _outer_ebp\n"
    "    call _inner\n"
    ".globl _outer_return\n"
    "_outer_return:\n"
    "    popl %ebp\n"
    "    ret\n"
    "_inner:\n"
    "    pushl %ebp\n"
    "    movl %esp, %ebp\n"
    "    pushl %ebx\n"
    "    pushl %esi\n"
    "    pushl %edi\n"
    "    movl %ebp, _inner_ebp\n"
    "    movl %esp, _inner_esp\n"
    "    movl $0x1b1b, %ebx\n"
    "    movl $0x1515, %esi\n"
    "    movl $0x1d1d, %edi\n"
    "    movl $0x1a1a, %eax\n"
    "    movl $0x1c1c, %ecx\n"
    "    movl $0x1212, %edx\n"
    "    pushl $_captured\n"
    "    call _RtlCaptureContext@4\n"
    ".globl _inner_return\n"
    "_inner_return:\n"
    "    popl %edi\n"
    "    popl %esi\n"
    "    popl %ebx\n"
    "    popl %ebp\n"
    "    ret\n");

int main(void)
{
    outer();
    const CONTEXT *c = &captured;
    printf("captured context\n");
    printf("  flags %#lx\n", c->ContextFlags);
    printf("  eip after the call %d, after the caller's call %d\n", c->Eip == (DWORD)inner_return, c->Eip == (DWORD)outer_return);
    printf("  ebp its own %d, the caller's %d\n", c->Ebp == inner_ebp, c->Ebp == outer_ebp);
    printf("  esp its own %d, the caller's %d\n", c->Esp == inner_esp, c->Esp == inner_ebp + 8);
    printf("  eax %#lx, ecx %#lx, edx %#lx\n", c->Eax, c->Ecx, c->Edx);
    printf("  ebx %#lx, esi %#lx, edi %#lx\n", c->Ebx, c->Esi, c->Edi);
    printf("  cs %#lx, ds %#lx, es %#lx, fs %#lx, gs %#lx, ss %#lx\n", c->SegCs, c->SegDs, c->SegEs, c->SegFs, c->SegGs, c->SegSs);
    return 0;
}

#endif
