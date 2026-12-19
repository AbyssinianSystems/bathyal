// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32 -msse2
//
// What a fault's CONTEXT reports beyond the general registers, and what survives
// continuing from it: segment selectors, the direction flag, x87 and SSE state.
// Before the fault the program pushes 1.0 and 0.0 on the x87 stack, puts a value
// in xmm0 and sets DF. The handler prints the context's view of that state and
// whether it runs with DF clear itself; after the continue the program checks that
// all three came back.

#include "seh_common.h"

#define DF 0x400

static void put_seg(const char *name, DWORD value)
{
    put(" ");
    put(name);
    put("=");
    put_hex(value);
}

static void put_bytes(const BYTE *b, int n)
{
    for (int i = n - 1; i >= 0; i--) {
        put(i == n - 1 ? "" : " ");
        put_hex(b[i]);
    }
}

static LONG CALLBACK handler(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord;
    ULONG_PTR flags;
    DWORD xmm0, mxcsr;

#ifdef _WIN64
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    const XMM_SAVE_AREA32 *f = &c->FltSave;
    DWORD control = f->ControlWord, status = f->StatusWord, tag = f->TagWord;
    const BYTE *st0 = (const BYTE *)&f->FloatRegisters[0];
    xmm0 = (DWORD)f->XmmRegisters[0].Low;
    mxcsr = c->MxCsr;
#else
    __asm__ volatile("pushfl; popl %0" : "=r"(flags));
    const FLOATING_SAVE_AREA *f = &c->FloatSave;
    DWORD control = f->ControlWord, status = f->StatusWord, tag = f->TagWord;
    const BYTE *st0 = f->RegisterArea;
    xmm0 = *(const DWORD *)&c->ExtendedRegisters[160];
    mxcsr = *(const DWORD *)&c->ExtendedRegisters[24];
#endif

    show_record("exception", e->ExceptionRecord);
    put("  segments:");
    put_seg("cs", c->SegCs);
    put_seg("ds", c->SegDs);
    put_seg("es", c->SegEs);
    put_seg("fs", c->SegFs);
    put_seg("gs", c->SegGs);
    put_seg("ss", c->SegSs);
    put("\n");
    yes_no("  context DF set", (c->EFlags & DF) != 0);
    yes_no("  handler runs with DF clear", (flags & DF) == 0);
    put("  x87 control ");
    put_hex(control);
    put(", status ");
    put_hex(status);
    put(", tag ");
    put_hex(tag);
    put("\n  x87 st0 bytes 9..0: ");
    put_bytes(st0, 10);
#ifndef _WIN64
    put("\n  x87 error selector ");
    put_hex(f->ErrorSelector & 0xffff);
    put(", extended abridged tag ");
    put_hex(c->ExtendedRegisters[4]);
#endif
    put("\n  mxcsr ");
    put_hex(mxcsr);
    put(", xmm0 low ");
    put_hex(xmm0);
    put("\n");

#ifdef _WIN64
    c->Rip += 2;
#else
    c->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

void entry(void)
{
    ULONG_PTR flags;
    DWORD top, next, xmm0;

    out = GetStdHandle(STD_OUTPUT_HANDLE);
    AddVectoredExceptionHandler(1, handler);

    put("ud2 with 1.0 and 0.0 on the x87 stack, xmm0 set, DF set\n");
    __asm__ volatile("fld1\n"
                     "fldz\n"
                     "movl $0x12345678, %%eax\n"
                     "movd %%eax, %%xmm0\n"
                     "std\n"
                     "ud2\n"
#ifdef _WIN64
                     "pushfq\n"
                     "popq %0\n"
#else
                     "pushfl\n"
                     "popl %0\n"
#endif
                     "cld\n"
                     "fstps %1\n"
                     "fstps %2\n"
                     "movd %%xmm0, %3\n"
                     : "=r"(flags), "=m"(top), "=m"(next), "=r"(xmm0)
                     :
                     : "eax", "xmm0", "memory", "cc");
    put("after continuing:\n");
    yes_no("  DF still set", (flags & DF) != 0);
    yes_no("  x87 stack kept (0.0 over 1.0)", top == 0 && next == 0x3f800000);
    yes_no("  xmm0 kept", xmm0 == 0x12345678);
    ExitProcess(0);
}
