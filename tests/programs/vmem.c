// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
// bathyal-skip-32: not yet ported to i686 (M4)
//
// Virtual memory: VirtualAlloc, VirtualFree, VirtualProtect and VirtualQuery.
// Reserve vs commit, 64K allocation granularity, page rounding, decommit, release,
// protection changes, error codes, and what VirtualQuery reports for the image
// itself. Addresses are printed as offsets from a known base, never absolutely.

#include <windows.h>

extern IMAGE_DOS_HEADER __ImageBase;

static HANDLE out;
static const char read_only_data[] = "constant";

static void put(const char *s)
{
    DWORD n = 0, written;
    while (s[n] != 0)
        n++;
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

static void put_dec(DWORD v)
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

static void yes_no(const char *label, int value)
{
    put(label);
    put(value ? ": yes\n" : ": no\n");
}

// Print a call's result: "label: ok" or "label: failed err=N".
static void result(const char *label, BOOL ok)
{
    DWORD err = GetLastError();
    put(label);
    if (ok) {
        put(": ok\n");
    } else {
        put(": failed err=");
        put_dec(err);
        put("\n");
    }
}

// VirtualQuery at p; addresses relative to base.
static void query(const char *label, const void *p, const void *base)
{
    MEMORY_BASIC_INFORMATION m;
    SIZE_T n = VirtualQuery(p, &m, sizeof(m));
    put(label);
    if (n != sizeof(m)) {
        put(": VirtualQuery failed err=");
        put_dec(GetLastError());
        put("\n");
        return;
    }
    put(": base+");
    put_hex((ULONG_PTR)m.BaseAddress - (ULONG_PTR)base);
    put(" allocbase=");
    if (m.AllocationBase == NULL)
        put("null");
    else {
        put("base+");
        put_hex((ULONG_PTR)m.AllocationBase - (ULONG_PTR)base);
    }
    put(" allocprotect=");
    put_hex(m.AllocationProtect);
    // A free region's size depends on what else is mapped nearby: not printed.
    if (m.State != MEM_FREE) {
        put(" size=");
        put_hex(m.RegionSize);
    }
    put(" state=");
    put_hex(m.State);
    put(" protect=");
    put_hex(m.Protect);
    put(" type=");
    put_hex(m.Type);
    put("\n");
}

void entry(void)
{
    char *a, *r, *c, *p;
    DWORD old;
    BOOL ok;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    // Reserve and commit one byte: a page, on a 64K boundary.
    a = VirtualAlloc(NULL, 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    yes_no("alloc 1 byte", a != NULL);
    yes_no("alloc 64K aligned", ((ULONG_PTR)a & 0xffff) == 0);
    a[0] = 1;
    a[4095] = 2;
    yes_no("alloc page readable and writable", a[0] == 1 && a[4095] == 2);
    query("query alloc", a, a);
    query("query past alloc page", a + 0x1000, a);

    // Reserve 1 MiB, then commit a range that straddles page boundaries.
    r = VirtualAlloc(NULL, 0x100000, MEM_RESERVE, PAGE_READWRITE);
    yes_no("reserve 1M", r != NULL);
    query("query reserved", r, r);
    c = VirtualAlloc(r + 0x3005, 0x2000, MEM_COMMIT, PAGE_READWRITE);
    yes_no("commit returns rounded-down page", c == r + 0x3000);
    query("query reserved before commit", r, r);
    query("query committed", r + 0x3000, r);
    query("query reserved after commit", r + 0x6000, r);
    c[0] = 'Z';

    // Protection changes.
    ok = VirtualProtect(r + 0x3000, 0x1000, PAGE_READONLY, &old);
    result("protect first committed page read-only", ok);
    put("old protect: ");
    put_hex(old);
    put("\n");
    query("query read-only page", r + 0x3000, r);
    query("query page after it", r + 0x4000, r);
    yes_no("read-only page still readable", c[0] == 'Z');
    ok = VirtualProtect(r, 0x1000, PAGE_READWRITE, &old);
    result("protect reserved page", ok);
    ok = VirtualProtect(r + 0x3000, 0x1000, 0, &old);
    result("protect with protection 0", ok);
    ok = VirtualProtect(r + 0x3000, 0x1000, PAGE_READONLY | PAGE_READWRITE, &old);
    result("protect with two base protections", ok);

    // Decommit and recommit: contents come back zero.
    ok = VirtualFree(r + 0x3000, 0x1000, MEM_DECOMMIT);
    result("decommit first committed page", ok);
    query("query decommitted page", r + 0x3000, r);
    query("query reserved start after decommit", r, r);
    p = VirtualAlloc(r + 0x3000, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    yes_no("recommit", p == r + 0x3000);
    yes_no("recommitted page is zero", p[0] == 0);

    // Release rules.
    ok = VirtualFree(r, 0x1000, MEM_RELEASE);
    result("release with nonzero size", ok);
    ok = VirtualFree(r + 0x1000, 0, MEM_RELEASE);
    result("release not at base", ok);
    ok = VirtualFree(r, 0, MEM_RELEASE);
    result("release", ok);
    query("query released", r, r);

    // Reserving at a chosen address.
    p = VirtualAlloc(r, 0x10000, MEM_RESERVE, PAGE_READWRITE);
    yes_no("reserve at freed address", p == r);
    p = VirtualAlloc(r + 0x1234, 0x1000, MEM_RESERVE, PAGE_READWRITE);
    result("reserve overlapping a reservation", p != NULL);
    p = VirtualAlloc(r + 0x20000 + 0x1234, 0x1000, MEM_RESERVE, PAGE_READWRITE);
    yes_no("reserve rounds address down to 64K", p == r + 0x20000);
    p = VirtualAlloc(r + 0x40000, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    result("commit at unreserved address", p != NULL);

    // Argument errors.
    p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, 0);
    result("alloc with protection 0", p != NULL);
    p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_READONLY | PAGE_READWRITE);
    result("alloc with two base protections", p != NULL);
    p = VirtualAlloc(NULL, 0x1000, 0, PAGE_READWRITE);
    result("alloc with no allocation type", p != NULL);
    p = VirtualAlloc(NULL, 0, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    result("alloc zero bytes", p != NULL);
    ok = VirtualFree(a, 0, 0x1234);
    result("free with invalid type", ok);

    // MEM_COMMIT alone with no address reserves and commits.
    p = VirtualAlloc(NULL, 0x2000, MEM_COMMIT, PAGE_READONLY);
    yes_no("commit-only alloc", p != NULL);
    query("query commit-only alloc", p, p);

    // The image itself.
    query("query image headers", &__ImageBase, &__ImageBase);
    query("query image code", (const void *)entry, &__ImageBase);
    query("query image read-only data", read_only_data, &__ImageBase);

    ExitProcess(0);
}
