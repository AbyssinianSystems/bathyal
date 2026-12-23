// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// Byte-range locks against reads and writes, and waiting for a lock: what a
// second handle on the same file may do inside a range the first handle locked
// exclusive or shared, what the locking handle itself may do, and LockFileEx
// without LOCKFILE_FAIL_IMMEDIATELY blocking until an unlock or a close frees the
// range. The harness runs it in an empty directory; it removes what it creates.

#include <stdio.h>
#include <windows.h>

static HANDLE open_shared(void)
{
    return CreateFileW(L"locked.bin", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
}

static void at(OVERLAPPED *o, DWORD offset)
{
    ZeroMemory(o, sizeof(*o));
    o->Offset = offset;
}

static void try_read(const char *label, HANDLE h, DWORD offset, DWORD length)
{
    char buf[64];
    OVERLAPPED o;
    DWORD n = 12345;
    at(&o, offset);
    SetLastError(0);
    BOOL ok = ReadFile(h, buf, length, &n, &o);
    printf("%s: %s, read %lu, error %lu\n", label, ok ? "ok" : "failed", n, GetLastError());
}

static void try_write(const char *label, HANDLE h, DWORD offset, DWORD length)
{
    char buf[64];
    OVERLAPPED o;
    DWORD n = 12345;
    memset(buf, 'w', sizeof(buf));
    at(&o, offset);
    SetLastError(0);
    BOOL ok = WriteFile(h, buf, length, &n, &o);
    printf("%s: %s, wrote %lu, error %lu\n", label, ok ? "ok" : "failed", n, GetLastError());
}

static BOOL lock(HANDLE h, DWORD flags, DWORD offset, DWORD length)
{
    OVERLAPPED o;
    at(&o, offset);
    return LockFileEx(h, flags, 0, length, 0, &o);
}

static BOOL unlock(HANDLE h, DWORD offset, DWORD length)
{
    OVERLAPPED o;
    at(&o, offset);
    return UnlockFileEx(h, 0, length, 0, &o);
}

static void result(const char *label, BOOL ok)
{
    printf("%s: %s, error %lu\n", label, ok ? "ok" : "failed", ok ? 0 : GetLastError());
}

static HANDLE holder;
static volatile LONG released;

static DWORD WINAPI unlock_later(void *arg)
{
    Sleep(200);
    InterlockedExchange(&released, 1);
    if (arg) {
        CloseHandle(holder);
    } else {
        unlock(holder, 0, 1);
    }
    return 0;
}

static void wait_for_lock(const char *label, HANDLE waiter, BOOL by_close)
{
    released = 0;
    HANDLE t = CreateThread(NULL, 0, unlock_later, by_close ? (void *)1 : NULL, 0, NULL);
    BOOL ok = lock(waiter, LOCKFILE_EXCLUSIVE_LOCK, 0, 1);
    printf("%s: %s, freed first %ld\n", label, ok ? "granted" : "failed", released);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    unlock(waiter, 0, 1);
}

int main(void)
{
    HANDLE a = open_shared();
    HANDLE b = open_shared();
    char data[100];
    DWORD n;
    memset(data, 'd', sizeof(data));
    WriteFile(a, data, sizeof(data), &n, NULL);

    puts("-- exclusive lock on 10..20 through a");
    result("lock", lock(a, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 10, 10));
    try_read("a reads 10..20", a, 10, 10);
    try_write("a writes 10..20", a, 10, 10);
    try_read("b reads 0..10", b, 0, 10);
    try_read("b reads 10..20", b, 10, 10);
    try_read("b reads 5..15", b, 5, 10);
    try_read("b reads 19..20", b, 19, 1);
    try_write("b writes 10..20", b, 10, 10);
    try_write("b writes 20..30", b, 20, 10);
    try_read("b reads 0..0", b, 10, 0);
    result("unlock", unlock(a, 10, 10));
    try_read("b reads 10..20 after unlock", b, 10, 10);

    puts("-- shared lock on 10..20 through a");
    result("lock", lock(a, LOCKFILE_FAIL_IMMEDIATELY, 10, 10));
    try_read("a reads 10..20", a, 10, 10);
    try_write("a writes 10..20", a, 10, 10);
    try_read("b reads 10..20", b, 10, 10);
    try_write("b writes 10..20", b, 10, 10);
    try_write("b writes 15..25", b, 15, 10);
    result("unlock", unlock(a, 10, 10));

    puts("-- the file pointer path");
    result("lock", lock(a, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 10, 10));
    LARGE_INTEGER to = {.QuadPart = 10}, zero = {.QuadPart = 0}, now;
    SetFilePointerEx(b, to, NULL, FILE_BEGIN);
    SetLastError(0);
    BOOL ok = ReadFile(b, data, 10, &n, NULL);
    DWORD error = GetLastError();
    SetFilePointerEx(b, zero, &now, FILE_CURRENT);
    printf("b reads at its pointer: %s, read %lu, error %lu, pointer then %lld\n", ok ? "ok" : "failed", n, error, now.QuadPart);
    result("unlock", unlock(a, 10, 10));

    puts("-- waiting for a lock");
    holder = a;
    result("a locks 0..1", lock(a, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1));
    wait_for_lock("b waits until a unlocks", b, FALSE);
    holder = open_shared();
    result("third handle locks 0..1", lock(holder, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1));
    wait_for_lock("b waits until it closes", b, TRUE);

    CloseHandle(a);
    CloseHandle(b);
    result("delete", DeleteFileW(L"locked.bin"));
    return 0;
}
