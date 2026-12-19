// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32 -lmsvcrt -O1
//
// Frame-based handlers. The exception happens two calls deeper than the guarded
// scope, so dispatch has to get through frames that saved nonvolatile registers. A
// vectored handler runs first and passes. The filter chooses to continue execution
// once, then to run the handler, which unwinds back into the guarded function.
//
// x64: MinGW-w64's __try1/__except1 register a scope with msvcrt's
// __C_specific_handler in the function's unwind data. MinGW's labels allow one
// __try1 per file, so guarded() is called once per case.
//
// x86: frames are a chain of registration records from fs:[0]. MinGW's x86 __try1
// moves esp behind the compiler's back, so guarded() is written in assembly: it
// links a record holding its handler, the esp to restore and the address to resume
// at, the way a compiler's __except keeps them. To run the handler, the frame
// handler calls RtlUnwind, which calls the handlers of the frames above with the
// unwinding flag and unlinks them, then restores esp and jumps back into guarded().
// deep() links a second record in between, whose handler reports each call.

#include "seh_common.h"
#include <excpt.h>

static volatile int mode;
static volatile int filter_calls;
static volatile int deep_returned;

static LONG CALLBACK vectored(EXCEPTION_POINTERS *e)
{
    put("  vectored handler: ");
    put_hex(e->ExceptionRecord->ExceptionCode);
    put("\n");
    return EXCEPTION_CONTINUE_SEARCH;
}

// x64: referenced only from the scope table __try1 writes in assembly.
__attribute__((used)) static long filter(EXCEPTION_POINTERS *e, void *frame)
{
    (void)frame;
    filter_calls++;
    show_record("  filter", e->ExceptionRecord);
    if (e->ExceptionRecord->ExceptionCode == 0xe0000002) {
        put("  filter continues execution\n");
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

#ifdef _WIN64
// Saves nonvolatile registers and keeps values in them across the faulting call.
static __attribute__((noinline)) int deeper(volatile int *p, int a, int b, int c)
{
    register int x __asm__("rbx") = a * 3;
    register int y __asm__("rsi") = b * 5;
    register int z __asm__("rdi") = c * 7;
    __asm__ volatile("" : "+r"(x), "+r"(y), "+r"(z));
    if (mode == 0)
        *p = x + y + z;
    else
        RaiseException(mode == 1 ? 0xe0000002 : 0xe0000003, 0, 0, NULL);
    __asm__ volatile("" : "+r"(x), "+r"(y), "+r"(z));
    deep_returned = 1;
    return x + y + z;
}

static __attribute__((noinline)) int deep(volatile int *p, int a)
{
    register long keep __asm__("r12") = a + 100;
    __asm__ volatile("" : "+r"(keep));
    int r = deeper(p, a, a + 1, a + 2);
    __asm__ volatile("" : "+r"(keep));
    return r + (int)keep;
}

static __attribute__((noinline)) void guarded(volatile int *p)
{
    __try1(filter)
    deep(p, 1);
    __except1
}

#else
// Saves nonvolatile registers and keeps values in them across the faulting call.
__attribute__((noinline, used)) int deeper(volatile int *p, int a, int b, int c)
{
    register int x __asm__("ebx") = a * 3;
    register int y __asm__("esi") = b * 5;
    register int z __asm__("edi") = c * 7;
    __asm__ volatile("" : "+r"(x), "+r"(y), "+r"(z));
    if (mode == 0)
        *p = x + y + z;
    else
        RaiseException(mode == 1 ? 0xe0000002 : 0xe0000003, 0, 0, NULL);
    __asm__ volatile("" : "+r"(x), "+r"(y), "+r"(z));
    deep_returned = 1;
    return x + y + z;
}

// A registration record. The guarded frame's adds the esp to restore and the
// address to resume at.
struct frame {
    struct frame *prev;
    void *handler;
    DWORD esp;
    DWORD resume;
};

__attribute__((used)) EXCEPTION_DISPOSITION __cdecl inner_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, void *dc)
{
    (void)frame;
    (void)c;
    (void)dc;
    if (r->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        put("  inner frame handler: unwinding, flags=");
        put_hex(r->ExceptionFlags);
        put("\n");
    } else {
        put("  inner frame handler: passing\n");
    }
    return ExceptionContinueSearch;
}

__attribute__((noinline, used)) int deep(volatile int *p, int a)
{
    struct frame inner = { 0, (void *)inner_handler, 0, 0 };
    __asm__ volatile("movl %%fs:0, %0" : "=r"(inner.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&inner) : "memory");
    int r = deeper(p, a, a + 1, a + 2);
    __asm__ volatile("movl %0, %%fs:0" : : "r"(inner.prev) : "memory");
    return r;
}

__attribute__((noreturn)) static void resume_at(DWORD esp, DWORD eip)
{
    __asm__ volatile("movl %0, %%esp\n jmp *%1" : : "r"(esp), "r"(eip) : "memory");
    __builtin_unreachable();
}

__attribute__((used)) EXCEPTION_DISPOSITION __cdecl frame_handler(EXCEPTION_RECORD *r, void *establisher, CONTEXT *c, void *dc)
{
    struct frame *f = establisher;
    EXCEPTION_POINTERS e = { r, c };
    (void)dc;
    if (r->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) {
        put("  guarded frame handler: unwinding\n");
        return ExceptionContinueSearch;
    }
    if (filter(&e, f) == EXCEPTION_CONTINUE_EXECUTION)
        return ExceptionContinueExecution;
    RtlUnwind(f, (void *)f->resume, r, NULL);
    put("  RtlUnwind returned\n");
    resume_at(f->esp, f->resume);
}

// void guarded(volatile int *p): links a struct frame, calls deep(p, 1), unlinks it.
// Saves ebx, esi, edi and ebp, which the frame handler's jump back does not restore.
void guarded(volatile int *p);
__asm__(
    ".text\n"
    ".globl _guarded\n"
    "_guarded:\n"
    "    pushl %ebp\n"
    "    movl %esp, %ebp\n"
    "    pushl %ebx\n"
    "    pushl %esi\n"
    "    pushl %edi\n"
    "    subl $16, %esp\n"
    "    movl $guarded_resume, 12(%esp)\n"
    "    movl %esp, 8(%esp)\n"
    "    movl $_frame_handler, 4(%esp)\n"
    "    movl %fs:0, %eax\n"
    "    movl %eax, (%esp)\n"
    "    movl %esp, %fs:0\n"
    "    pushl $1\n"
    "    pushl 8(%ebp)\n"
    "    call _deep\n"
    "    addl $8, %esp\n"
    "guarded_resume:\n"
    "    movl (%esp), %eax\n"
    "    movl %eax, %fs:0\n"
    "    addl $16, %esp\n"
    "    popl %edi\n"
    "    popl %esi\n"
    "    popl %ebx\n"
    "    popl %ebp\n"
    "    ret\n");

#endif

static void run(const char *label, int m, volatile int *p)
{
    put(label);
    put("\n");
    mode = m;
    filter_calls = 0;
    deep_returned = 0;
    guarded(p);
    put("  back in entry; filter calls: ");
    put_hex(filter_calls);
    put(deep_returned ? "; deeper returned\n" : "; deeper did not return\n");
}

void entry(void)
{
    // Nonvolatile registers that must survive the unwind into guarded().
#ifdef _WIN64
    register long r1 __asm__("r13") = 0x1313;
    register long r2 __asm__("r14") = 0x1414;
    register long r3 __asm__("r15") = 0x1515;
#define KEPT "entry's r13, r14, r15 kept"
#else
    register long r1 __asm__("ebx") = 0x1313;
    register long r2 __asm__("esi") = 0x1414;
    register long r3 __asm__("edi") = 0x1515;
#define KEPT "entry's ebx, esi, edi kept"
#endif
    __asm__ volatile("" : "+r"(r1), "+r"(r2), "+r"(r3));

    out = GetStdHandle(STD_OUTPUT_HANDLE);
    AddVectoredExceptionHandler(1, vectored);

    run("access violation in a nested call", 0, (volatile int *)0x50);
    run("RaiseException continued by the filter", 1, (volatile int *)0x50);
    run("RaiseException handled", 2, (volatile int *)0x50);

    __asm__ volatile("" : "+r"(r1), "+r"(r2), "+r"(r3));
    yes_no(KEPT, r1 == 0x1313 && r2 == 0x1414 && r3 == 0x1515);
    ExitProcess(0);
}
