// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32 -lntdll -fno-tree-loop-distribute-patterns
//
// GetSystemInfo, GetNativeSystemInfo and the NtQuerySystemInformation class behind
// them (SystemBasicInformation). Prints only what does not depend on the machine:
// page size, granularity, address range, architecture, and how the processor count
// relates to the processor mask. The count itself, the processor level and the
// revision are never printed. The NT call's status, returned length and agreement
// with GetSystemInfo show whether the count is real: a failed query makes a
// fallback count look plausible.

#include <windows.h>
#include <winternl.h>

static HANDLE out;

static void put(const char *s)
{
    DWORD n = 0, written;
    while (s[n] != 0)
        n++;
    WriteFile(out, s, n, &written, NULL);
}

static void put_hex(ULONG_PTR v)
{
    char buf[2 * sizeof(v) + 1];
    int i = sizeof(buf) - 1;
    buf[i] = 0;
    do {
        buf[--i] = "0123456789abcdef"[v % 16];
        v /= 16;
    } while (v != 0);
    put("0x");
    put(buf + i);
}

static void field(const char *label, ULONG_PTR v)
{
    put(label);
    put_hex(v);
    put("\n");
}

static void check(const char *label, BOOL ok)
{
    put(label);
    put(ok ? "yes\n" : "no\n");
}

static DWORD bits(DWORD_PTR mask)
{
    DWORD n = 0;
    for (; mask != 0; mask &= mask - 1)
        n++;
    return n;
}

static void show(const char *name, const SYSTEM_INFO *si)
{
    put(name);
    put("\n");
    field("  architecture ", si->wProcessorArchitecture);
    field("  reserved ", si->wReserved);
    field("  page size ", si->dwPageSize);
    field("  lowest address ", (ULONG_PTR)si->lpMinimumApplicationAddress);
    field("  highest address ", (ULONG_PTR)si->lpMaximumApplicationAddress);
    field("  processor type ", si->dwProcessorType);
    field("  granularity ", si->dwAllocationGranularity);
    check("  count at least 1: ", si->dwNumberOfProcessors >= 1);
    check("  count fits the mask: ", si->dwNumberOfProcessors <= 8 * sizeof(DWORD_PTR));
    check("  one mask bit per processor: ", bits(si->dwActiveProcessorMask) == si->dwNumberOfProcessors);
}

static void query(const char *label, SYSTEM_BASIC_INFORMATION *info, ULONG length)
{
    ULONG returned = 0xdddddddd;
    NTSTATUS status = NtQuerySystemInformation(SystemBasicInformation, info, length, &returned);
    put(label);
    put_hex((ULONG)status);
    put(" returned length ");
    put_hex(returned);
    put("\n");
}

void entry(void)
{
    SYSTEM_INFO si, native;
    // One spare element: a call that writes the 64-bit layout into a 32-bit
    // buffer shows up as a changed guard, not as a crash.
    SYSTEM_BASIC_INFORMATION info[2];
    unsigned char *raw = (unsigned char *)info;
    BOOL intact = TRUE;
    NTSTATUS status;
    DWORD i;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    GetSystemInfo(&si);
    show("GetSystemInfo", &si);
    GetNativeSystemInfo(&native);
    show("GetNativeSystemInfo", &native);
    check("same count from both: ", si.dwNumberOfProcessors == native.dwNumberOfProcessors);

    put("NtQuerySystemInformation(SystemBasicInformation)\n");
    for (i = 0; i < sizeof(info); i++)
        raw[i] = 0xAA;
    query("  exact length: ", info, sizeof(info[0]));
    check("  count matches GetSystemInfo: ", (DWORD)(unsigned char)info[0].NumberOfProcessors == si.dwNumberOfProcessors);
    for (i = sizeof(info[0]); i < sizeof(info); i++)
        intact = intact && raw[i] == 0xAA;
    check("  nothing written past the buffer: ", intact);
    query("  one byte short: ", info, sizeof(info[0]) - 1);
    query("  one byte long: ", info, sizeof(info[0]) + 1);
    query("  zero length: ", info, 0);
    query("  null buffer, zero length: ", NULL, 0);
    status = NtQuerySystemInformation(SystemBasicInformation, info, sizeof(info[0]), NULL);
    field("  no returned length: ", (ULONG)status);

    ExitProcess(0);
}
