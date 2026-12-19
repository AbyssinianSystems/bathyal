// SPDX-License-Identifier: GPL-3.0-or-later
//
// Output helpers shared by the exception tests: WriteFile only, no CRT.

#include <windows.h>

static HANDLE out;

static void put(const char *s)
{
    DWORD n = 0, written;
    // The barrier keeps GCC from turning the loop into a strlen call, which
    // -nostdlib builds cannot link.
    while (s[n] != 0) {
        n++;
        __asm__("" : "+r"(n));
    }
    WriteFile(out, s, n, &written, NULL);
}

static void put_hex(ULONG_PTR v)
{
    char buf[19];
    int i = sizeof(buf) - 1;
    buf[i] = 0;
    do {
        buf[--i] = "0123456789abcdef"[v & 15];
        v >>= 4;
    } while (v != 0);
    buf[--i] = 'x';
    buf[--i] = '0';
    put(buf + i);
}

__attribute__((unused)) static void yes_no(const char *label, int value)
{
    put(label);
    put(value ? ": yes\n" : ": no\n");
}

// Print an exception record's code, flags, parameter count and parameters.
__attribute__((unused)) static void show_record(const char *label, const EXCEPTION_RECORD *r)
{
    DWORD i;
    put(label);
    put(": code=");
    put_hex(r->ExceptionCode);
    put(" flags=");
    put_hex(r->ExceptionFlags);
    put(" params=");
    put_hex(r->NumberParameters);
    for (i = 0; i < r->NumberParameters && i < EXCEPTION_MAXIMUM_PARAMETERS; i++) {
        put(" ");
        put_hex(r->ExceptionInformation[i]);
    }
    put("\n");
}
