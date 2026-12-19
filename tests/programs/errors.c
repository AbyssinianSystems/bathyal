// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
// bathyal-skip-32: not yet ported to i686 (M4)
//
// Error paths of the M1 kernel32 functions: bad handles, zero lengths, and what
// GetLastError and the "written" out-parameter hold afterwards. Uses only the five
// M1 imports. Results are reported with WriteFile to standard output, which the
// harness captures through a pipe. Handle values themselves are never printed:
// they differ between Windows and Bathyal.

#include <windows.h>

static HANDLE out;

static void put(const char *s)
{
    DWORD n = 0, written;
    while (s[n] != 0)
        n++;
    WriteFile(out, s, n, &written, NULL);
}

static void put_decimal(DWORD v)
{
    char buf[11];
    int i = sizeof(buf) - 1;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    put(buf + i);
}

// Print "label: ret=R err=E written=W". The error is read right after the call.
static void report(const char *label, BOOL ret, DWORD err, DWORD written)
{
    put(label);
    put(": ret=");
    put_decimal((DWORD)ret);
    put(" err=");
    put_decimal(err);
    put(" written=");
    put_decimal(written);
    put("\n");
}

static void handle_kind(const char *label, HANDLE h, DWORD err)
{
    put(label);
    if (h == NULL)
        put(": null");
    else if (h == INVALID_HANDLE_VALUE)
        put(": invalid");
    else
        put(": valid");
    put(" err=");
    put_decimal(err);
    put("\n");
}

void entry(void)
{
    static const WCHAR wide[] = L"x";
    DWORD written, err;
    BOOL ret;
    HANDLE h;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    h = GetStdHandle(STD_ERROR_HANDLE);
    handle_kind("GetStdHandle(STD_ERROR_HANDLE)", h, 0);

    h = GetStdHandle(12345);
    err = GetLastError();
    handle_kind("GetStdHandle(12345)", h, err);

    written = 99;
    ret = WriteFile(NULL, "x", 1, &written, NULL);
    err = GetLastError();
    report("WriteFile(NULL)", ret, err, written);

    written = 99;
    ret = WriteFile((HANDLE)(ULONG_PTR)0x1234, "x", 1, &written, NULL);
    err = GetLastError();
    report("WriteFile(0x1234)", ret, err, written);

    // The last error survives a later successful call.
    written = 99;
    ret = WriteFile(out, "", 0, &written, NULL);
    err = GetLastError();
    report("WriteFile(stdout, 0 bytes)", ret, err, written);

    written = 99;
    ret = WriteConsoleW(NULL, wide, 1, &written, NULL);
    err = GetLastError();
    report("WriteConsoleW(NULL)", ret, err, written);

    written = 99;
    ret = WriteConsoleW((HANDLE)(ULONG_PTR)0x1234, wide, 1, &written, NULL);
    err = GetLastError();
    report("WriteConsoleW(0x1234)", ret, err, written);

    written = 99;
    ret = WriteConsoleW(out, wide, 0, &written, NULL);
    err = GetLastError();
    report("WriteConsoleW(stdout pipe, 0 chars)", ret, err, written);

    written = 99;
    ret = WriteConsoleW(out, wide, 1, &written, NULL);
    err = GetLastError();
    report("WriteConsoleW(stdout pipe)", ret, err, written);

    ExitProcess(0);
}
