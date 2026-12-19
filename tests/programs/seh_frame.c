// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32 -lmsvcrt -O1
// bathyal-skip-32: uses x64 CONTEXT fields, and x86 exceptions are not implemented yet (M4)
//
// Frame-based handlers through MinGW-w64's __try1/__except1, which register a
// scope with msvcrt's __C_specific_handler in the function's unwind data. The
// exception happens two calls deeper than the guarded scope, so dispatch has to
// unwind through frames that saved nonvolatile registers. A vectored handler runs
// first and passes. The filter chooses to continue execution once, then to run the
// handler, which unwinds back into the guarded function.
//
// MinGW's labels allow one __try1 per file, so guarded() is called once per case.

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

// Referenced only from the scope table __try1 writes in assembly.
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
    register long r13 __asm__("r13") = 0x1313;
    register long r14 __asm__("r14") = 0x1414;
    register long r15 __asm__("r15") = 0x1515;
    __asm__ volatile("" : "+r"(r13), "+r"(r14), "+r"(r15));

    out = GetStdHandle(STD_OUTPUT_HANDLE);
    AddVectoredExceptionHandler(1, vectored);

    run("access violation in a nested call", 0, (volatile int *)0x50);
    run("RaiseException continued by the filter", 1, (volatile int *)0x50);
    run("RaiseException handled", 2, (volatile int *)0x50);

    __asm__ volatile("" : "+r"(r13), "+r"(r14), "+r"(r15));
    yes_no("entry's r13, r14, r15 kept", r13 == 0x1313 && r14 == 0x1414 && r15 == 0x1515);
    ExitProcess(0);
}
