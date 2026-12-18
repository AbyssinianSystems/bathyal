// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32 -Wno-array-bounds
// (-Wno-array-bounds: GCC misreports the GS-relative read inside NtCurrentTeb.)
//
// Milestone 1: hello console.
//
// Writes text with WriteConsoleW. When standard output is not a console (a pipe or
// file, which is how the test harness captures it), WriteConsoleW fails on Windows;
// the program then reports the error code and writes the text with WriteFile.
// Also checks that GS points at a TEB whose NT_TIB.Self points back at itself.
// Exits with code 42.
//
// Built without the C runtime so it imports only GetStdHandle, WriteConsoleW,
// WriteFile, GetLastError and ExitProcess. No printf: numbers are formatted by hand.

#include <windows.h>

static HANDLE out;

static void write_bytes(const char *s, DWORD n)
{
    DWORD written;
    WriteFile(out, s, n, &written, NULL);
}

static void write_decimal(DWORD v)
{
    char buf[10];
    int i = sizeof(buf);
    do {
        buf[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    write_bytes(buf + i, (DWORD)(sizeof(buf) - i));
}

// Print an ASCII-only wide string.
static void print(const WCHAR *text)
{
    DWORD len = 0, written;
    while (text[len] != 0)
        len++;
    if (WriteConsoleW(out, text, len, &written, NULL))
        return;

    DWORD error = GetLastError();
    char narrow[128];
    DWORD i;
    for (i = 0; i < len && i < sizeof(narrow); i++)
        narrow[i] = (char)text[i];
    write_bytes("WriteConsoleW failed: ", 22);
    write_decimal(error);
    write_bytes("\n", 1);
    write_bytes(narrow, i);
}

void entry(void)
{
    // NtCurrentTeb() is an inline GS read in MinGW's headers, not an import.
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    int teb_ok = tib != NULL && tib->Self == tib;

    out = GetStdHandle(STD_OUTPUT_HANDLE);
    print(teb_ok ? L"teb ok\n" : L"teb bad\n");
    print(L"Hello from Bathyal\n");
    ExitProcess(42);
}
