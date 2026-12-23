// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32 -lntdll -fno-tree-loop-distribute-patterns
// bathyal-allow-stub-32: a WoW64 argument Bathyal does not convert yet
//
// Virtual memory ranges that wrap or leave the address space: address plus size, or
// that sum rounded up to a page, passes the top of user memory or of a pointer.
// Each case prints the NTSTATUS of the NT call and the last error of its kernel32
// wrapper. Several statuses share one Win32 error, so both are needed.
// Addresses differ between runs, so sizes are derived from them and only the case
// names are printed.

#include <windows.h>

NTSYSAPI LONG NTAPI NtAllocateVirtualMemory(HANDLE, PVOID *, ULONG_PTR, SIZE_T *, ULONG, ULONG);
NTSYSAPI LONG NTAPI NtFreeVirtualMemory(HANDLE, PVOID *, SIZE_T *, ULONG);
NTSYSAPI LONG NTAPI NtProtectVirtualMemory(HANDLE, PVOID *, SIZE_T *, ULONG, ULONG *);

#define PAGE ((SIZE_T)0x1000)
#define MAX (~(SIZE_T)0)

static HANDLE out;
// One past the highest user address GetSystemInfo reports.
static ULONG_PTR top;

static void put(const char *s)
{
    DWORD n = 0, written;
    while (s[n] != 0)
        n++;
    WriteFile(out, s, n, &written, NULL);
}

static void put_number(DWORD v, DWORD base)
{
    char buf[11];
    int i = sizeof(buf) - 1;
    buf[i] = 0;
    do {
        buf[--i] = "0123456789abcdef"[v % base];
        v /= base;
    } while (v != 0);
    put(buf + i);
}

static void report(LONG status, BOOL ok, DWORD err)
{
    put(": status=0x");
    put_number((DWORD)status, 16);
    if (ok) {
        put(" ok\n");
    } else {
        put(" err=");
        put_number(err, 10);
        put("\n");
    }
}

// A case that succeeds would change the memory later cases use, so an allocation
// is released again.
static void alloc_case(const char *label, void *addr, SIZE_T size, DWORD type, DWORD protect)
{
    PVOID base = addr;
    SIZE_T n = size, zero = 0;
    LONG status = NtAllocateVirtualMemory(GetCurrentProcess(), &base, 0, &n, type, protect);
    if (status >= 0 && (type & MEM_RESERVE))
        NtFreeVirtualMemory(GetCurrentProcess(), &base, &zero, MEM_RELEASE);
    SetLastError(0);
    void *p = VirtualAlloc(addr, size, type, protect);
    DWORD err = GetLastError();
    if (p != NULL && (type & MEM_RESERVE))
        VirtualFree(p, 0, MEM_RELEASE);
    put(label);
    report(status, p != NULL, err);
}

static void free_case(const char *label, void *addr, SIZE_T size, DWORD type)
{
    PVOID base = addr;
    SIZE_T n = size;
    LONG status = NtFreeVirtualMemory(GetCurrentProcess(), &base, &n, type);
    SetLastError(0);
    BOOL ok = VirtualFree(addr, size, type);
    DWORD err = GetLastError();
    put(label);
    report(status, ok, err);
}

static void protect_case(const char *label, void *addr, SIZE_T size, DWORD protect)
{
    PVOID base = addr;
    SIZE_T n = size;
    DWORD old;
    LONG status = NtProtectVirtualMemory(GetCurrentProcess(), &base, &n, protect, &old);
    SetLastError(0);
    BOOL ok = VirtualProtect(addr, size, protect, &old);
    DWORD err = GetLastError();
    put(label);
    report(status, ok, err);
}

struct size_case {
    const char *label;
    SIZE_T size;
};

// Sizes for a range starting at `addr`, from the largest down to one that ends
// exactly at the top of user memory.
#define SIZE_CASES 9
static void size_cases(struct size_case *c, void *addr)
{
    ULONG_PTR a = (ULONG_PTR)addr;
    c[0].label = "size max";
    c[0].size = MAX;
    c[1].label = "size max page";
    c[1].size = MAX - PAGE + 1;
    c[2].label = "end wraps to 1";
    c[2].size = 0 - a + 1;
    c[3].label = "end wraps to 0";
    c[3].size = 0 - a;
    c[4].label = "end max, page end wraps";
    c[4].size = 0 - a - 1;
    c[5].label = "end in last page boundary";
    c[5].size = 0 - a - PAGE;
    c[6].label = "end a page past top";
    c[6].size = top - a + PAGE;
    c[7].label = "end a byte past top";
    c[7].size = top - a + 1;
    c[8].label = "end at top";
    c[8].size = top - a;
}

void entry(void)
{
    struct size_case c[SIZE_CASES];
    SYSTEM_INFO info;
    char *m, *gone;
    int i;

    out = GetStdHandle(STD_OUTPUT_HANDLE);
    GetSystemInfo(&info);
    top = (ULONG_PTR)info.lpMaximumApplicationAddress + 1;

    // 128K reserved, its first two pages committed; and an address known to be free.
    m = VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE);
    VirtualAlloc(m, 2 * PAGE, MEM_COMMIT, PAGE_READWRITE);
    gone = VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE);
    VirtualFree(gone, 0, MEM_RELEASE);
    m[0] = 'm';
    m[PAGE] = 'n';

    put("-- reserve anywhere\n");
    alloc_case("size max", NULL, MAX, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("size max page", NULL, MAX - PAGE + 1, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("size max 64K", NULL, MAX - 0xffff, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("size half of max", NULL, MAX / 2 + 1, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("size a page past top", NULL, top + PAGE, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("size a byte past top", NULL, top + 1, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("size top", NULL, top, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("size top less 64K", NULL, top - 0x10000, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("size max, protection 0", NULL, MAX, MEM_RESERVE, 0);
    alloc_case("size max, reserve and commit", NULL, MAX, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    alloc_case("size max, commit", NULL, MAX, MEM_COMMIT, PAGE_READWRITE);

    put("-- reserve at a free address\n");
    size_cases(c, gone);
    for (i = 0; i < SIZE_CASES; i++)
        alloc_case(c[i].label, gone, c[i].size, MEM_RESERVE, PAGE_READWRITE);

    size_cases(c, m);
    put("-- reserve at a reserved address\n");
    for (i = 0; i < SIZE_CASES; i++)
        alloc_case(c[i].label, m, c[i].size, MEM_RESERVE, PAGE_READWRITE);
    put("-- commit\n");
    for (i = 0; i < SIZE_CASES; i++)
        alloc_case(c[i].label, m, c[i].size, MEM_COMMIT, PAGE_READWRITE);
    alloc_case("end past the allocation", m, 0x21000, MEM_COMMIT, PAGE_READWRITE);
    put("-- protect\n");
    for (i = 0; i < SIZE_CASES; i++)
        protect_case(c[i].label, m, c[i].size, PAGE_READONLY);
    protect_case("size max, protection 0", m, MAX, 0);
    protect_case("end past the allocation", m, 0x21000, PAGE_READONLY);
    protect_case("end in reserved pages", m, 3 * PAGE, PAGE_READONLY);
    put("-- decommit\n");
    for (i = 0; i < SIZE_CASES; i++)
        free_case(c[i].label, m, c[i].size, MEM_DECOMMIT);
    free_case("end past the allocation", m, 0x21000, MEM_DECOMMIT);
    put("-- release\n");
    for (i = 0; i < SIZE_CASES; i++)
        free_case(c[i].label, m, c[i].size, MEM_RELEASE);
    free_case("end past the allocation", m, 0x21000, MEM_RELEASE);

    put("-- addresses past top\n");
    alloc_case("reserve one byte at top", (void *)top, 1, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("commit one byte at top", (void *)top, 1, MEM_COMMIT, PAGE_READWRITE);
    protect_case("protect one byte at top", (void *)top, 1, PAGE_READONLY);
    free_case("decommit one byte at top", (void *)top, 1, MEM_DECOMMIT);
    free_case("release at top", (void *)top, 0, MEM_RELEASE);
    alloc_case("reserve the last page", (void *)(MAX - PAGE + 1), PAGE, MEM_RESERVE, PAGE_READWRITE);
    alloc_case("commit the last page", (void *)(MAX - PAGE + 1), PAGE, MEM_COMMIT, PAGE_READWRITE);
    protect_case("protect the last page", (void *)(MAX - PAGE + 1), PAGE, PAGE_READONLY);
    free_case("decommit the last page", (void *)(MAX - PAGE + 1), PAGE, MEM_DECOMMIT);
    free_case("release the last page", (void *)(MAX - PAGE + 1), 0, MEM_RELEASE);

    // None of it touched the allocation: both pages are still there and writable.
    put(m[0] == 'm' && m[PAGE] == 'n' ? "contents kept\n" : "contents changed\n");
    m[0] = 'w';
    m[PAGE] = 'w';
    put("still writable\n");
    ExitProcess(0);
}
