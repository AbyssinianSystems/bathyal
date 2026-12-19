// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
//
// Vectored exception handlers: hardware exceptions (access violation on read and
// write, illegal instruction, breakpoint, integer divide by zero) and RaiseException.
// Each faulting instruction is two bytes (int3 is one), so the handler resumes after
// it by advancing the instruction pointer. The address of each faulting instruction
// is put in rdx (edx on x86) first, so the handler can check ExceptionAddress and
// the context's instruction pointer without printing addresses. The labels name the
// x64 registers on both builds, so the two outputs differ only where Windows does.

#include "seh_common.h"

#ifdef _WIN64
typedef DWORD64 reg_t;
#define MAGIC 0x1122334455667788ULL
#define PC(c) ((c)->Rip)
#define DX(c) ((c)->Rdx)
#define BX(c) ((c)->Rbx)
#define LOAD_PC "leaq 1f(%%rip), %%rdx\n"
#define R(x) "%%r" #x
#define CLOBBER_DX "rdx"
#define CLOBBER_AX "rax"
#else
typedef DWORD reg_t;
#define MAGIC 0x11223344UL
#define PC(c) ((c)->Eip)
#define DX(c) ((c)->Edx)
#define BX(c) ((c)->Ebx)
#define LOAD_PC "movl $1f, %%edx\n"
#define R(x) "%%e" #x
#define CLOBBER_DX "edx"
#define CLOBBER_AX "eax"
#endif

static int calls;
static int order[8];

static LONG CALLBACK skip(EXCEPTION_POINTERS *e)
{
    EXCEPTION_RECORD *r = e->ExceptionRecord;
    CONTEXT *c = e->ContextRecord;

    order[calls++ & 7] = 2;
    show_record("exception", r);
    if (r->ExceptionCode == 0xe0000001) {
        yes_no("  exception address set", r->ExceptionAddress != NULL);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    yes_no("  exception address is the instruction", (reg_t)r->ExceptionAddress == DX(c));
    yes_no("  context rip is the instruction", PC(c) == DX(c));
    yes_no("  context rbx kept", BX(c) == MAGIC);
    yes_no("  context segments", c->SegCs != 0 && c->SegSs != 0);
    put("  context flags: ");
    put_hex(c->ContextFlags & CONTEXT_ALL);
    put("\n");
    PC(c) += r->ExceptionCode == EXCEPTION_BREAKPOINT ? 1 : 2;
    BX(c) = 0x99;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG CALLBACK first(EXCEPTION_POINTERS *e)
{
    (void)e;
    order[calls++ & 7] = 1;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void check_rbx(reg_t rbx)
{
    yes_no("  rbx changed by handler", rbx == 0x99);
}

void entry(void)
{
    reg_t rbx;
    ULONG_PTR args[2] = { 0x1234, 0xabcd };
    PVOID h1, h2;

    out = GetStdHandle(STD_OUTPUT_HANDLE);
    h2 = AddVectoredExceptionHandler(0, skip);
    h1 = AddVectoredExceptionHandler(1, first);
    yes_no("handlers added", h1 != NULL && h2 != NULL);

    put("read from 0x10\n");
    __asm__ volatile(LOAD_PC "1: movl (" R(ax) "), %%eax"
                     : "=b"(rbx) : "a"(0x10), "b"(MAGIC) : CLOBBER_DX, "memory");
    check_rbx(rbx);

    put("write to 0x20\n");
    __asm__ volatile(LOAD_PC "1: movl %%eax, (" R(cx) ")"
                     : "=b"(rbx) : "c"(0x20), "a"(0), "b"(MAGIC) : CLOBBER_DX, "memory");
    check_rbx(rbx);

    put("ud2\n");
    __asm__ volatile(LOAD_PC "1: ud2"
                     : "=b"(rbx) : "b"(MAGIC) : CLOBBER_DX, "memory");
    check_rbx(rbx);

    put("int3\n");
    __asm__ volatile(LOAD_PC "1: int3"
                     : "=b"(rbx) : "b"(MAGIC) : CLOBBER_DX, "memory");
    check_rbx(rbx);

    put("divide by zero\n");
    // div faults on a zero divisor whatever edx holds.
    __asm__ volatile("movl $1, %%eax\n " LOAD_PC "1: divl %%ecx"
                     : "=b"(rbx) : "c"(0), "b"(MAGIC) : CLOBBER_AX, CLOBBER_DX, "memory");
    check_rbx(rbx);

    put("RaiseException\n");
    RaiseException(0xe0000001, 0, 2, args);
    put("RaiseException returned\n");

    put("handler order:");
    for (int i = 0; i < calls && i < 8; i++)
        put(order[i] == 1 ? " first" : " skip");
    put("\n");

    yes_no("remove first", RemoveVectoredExceptionHandler(h1) != 0);
    yes_no("remove first again", RemoveVectoredExceptionHandler(h1) != 0);
    calls = 0;
    RaiseException(0xe0000001, 0, 0, NULL);
    put("after removal, handlers called:");
    for (int i = 0; i < calls && i < 8; i++)
        put(order[i] == 1 ? " first" : " skip");
    put("\n");

    ExitProcess(0);
}
