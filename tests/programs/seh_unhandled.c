// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
//
// The top-level exception filter. With no handler, an exception reaches the filter
// set by SetUnhandledExceptionFilter. EXCEPTION_CONTINUE_EXECUTION resumes with the
// filter's context; EXCEPTION_EXECUTE_HANDLER ends the process with the exception
// code as its exit code.

#include "seh_common.h"

#ifdef _WIN64
#define CX "rcx"
#else
#define CX "ecx"
#endif

static int faults;

static LONG WINAPI filter(EXCEPTION_POINTERS *e)
{
    show_record("filter", e->ExceptionRecord);
    if (++faults == 1) {
        put("  continuing past the instruction\n");
#ifdef _WIN64
        e->ContextRecord->Rip += 2;
#else
        e->ContextRecord->Eip += 2;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    put("  executing handler: the process ends\n");
    return EXCEPTION_EXECUTE_HANDLER;
}

void entry(void)
{
    out = GetStdHandle(STD_OUTPUT_HANDLE);
    SetUnhandledExceptionFilter(filter);

    put("first write to 0x30\n");
    __asm__ volatile("movl %%eax, (%%" CX ")" : : "c"(0x30), "a"(0) : "memory");
    put("continued\n");

    put("second write to 0x40\n");
    __asm__ volatile("movl %%eax, (%%" CX ")" : : "c"(0x40), "a"(0) : "memory");
    put("not reached\n");
    ExitProcess(1);
}
