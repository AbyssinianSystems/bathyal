// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
// bathyal-skip-32: not yet ported to i686 (M4)
//
// Critical sections on one thread (initialize, recursive enter, leave, delete) and
// SetUnhandledExceptionFilter returning the previous filter. Prints the documented
// CRITICAL_SECTION fields LockCount and RecursionCount, and whether OwningThread is
// set. Thread ids themselves are never printed: they differ between systems.

#include <windows.h>

static HANDLE out;

static void put(const char *s)
{
    DWORD n = 0, written;
    while (s[n] != 0)
        n++;
    WriteFile(out, s, n, &written, NULL);
}

static void put_int(LONG v)
{
    char buf[12];
    int i = sizeof(buf) - 1;
    DWORD u = v < 0 ? (DWORD)-v : (DWORD)v;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + u % 10);
        u /= 10;
    } while (u != 0);
    if (v < 0)
        buf[--i] = '-';
    put(buf + i);
}

static void show(const char *label, CRITICAL_SECTION *cs)
{
    put(label);
    put(": LockCount=");
    put_int(cs->LockCount);
    put(" RecursionCount=");
    put_int(cs->RecursionCount);
    put(cs->OwningThread != NULL ? " owned\n" : " unowned\n");
}

static LONG WINAPI filter_a(EXCEPTION_POINTERS *e) { (void)e; return EXCEPTION_CONTINUE_SEARCH; }
static LONG WINAPI filter_b(EXCEPTION_POINTERS *e) { (void)e; return EXCEPTION_CONTINUE_SEARCH; }

void entry(void)
{
    CRITICAL_SECTION cs;
    LPTOP_LEVEL_EXCEPTION_FILTER previous;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    InitializeCriticalSection(&cs);
    show("initialized", &cs);
    EnterCriticalSection(&cs);
    show("entered once", &cs);
    EnterCriticalSection(&cs);
    show("entered twice", &cs);
    LeaveCriticalSection(&cs);
    show("left once", &cs);
    LeaveCriticalSection(&cs);
    show("left twice", &cs);
    DeleteCriticalSection(&cs);

    previous = SetUnhandledExceptionFilter(filter_a);
    put(previous == NULL ? "first filter: previous was null\n" : "first filter: previous was set\n");
    previous = SetUnhandledExceptionFilter(filter_b);
    put(previous == filter_a ? "second filter: previous was filter_a\n" : "second filter: previous was something else\n");
    previous = SetUnhandledExceptionFilter(NULL);
    put(previous == filter_b ? "reset: previous was filter_b\n" : "reset: previous was something else\n");

    ExitProcess(0);
}
