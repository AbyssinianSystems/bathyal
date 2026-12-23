// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// Bad buffers passed through kernel32 to NT system calls. Windows probes a
// caller's buffer in the system call and fails the call instead of faulting:
// ERROR_NOACCESS from kernel32, or ERROR_INVALID_USER_BUFFER for WriteFile's data. Only calls whose kernel32
// wrapper hands the buffer straight to the system call are used: anything kernel32
// itself would touch faults on Windows too.

#include <stdio.h>
#include <windows.h>

#define BAD ((void *)16)

static unsigned long position(HANDLE f)
{
    LARGE_INTEGER zero = {0}, now;
    SetFilePointerEx(f, zero, &now, FILE_CURRENT);
    return (unsigned long)now.QuadPart;
}

static void report(const char *label, BOOL ret, DWORD n)
{
    DWORD err = GetLastError();
    printf("%s: ret=%d err=%lu n=%lu\n", label, ret ? 1 : 0, err, n);
}

int main(void)
{
    const wchar_t *name = L"bad_pointers.tmp";
    HANDLE f = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        printf("CreateFileW failed: %lu\n", GetLastError());
        return 1;
    }
    DWORD n = 99;

    SetLastError(0);
    BOOL ret = WriteFile(f, BAD, 4, &n, NULL);
    report("WriteFile from a bad buffer", ret, n);

    ret = WriteFile(f, "abcdefgh", 8, &n, NULL);
    report("WriteFile 8 bytes", ret, n);
    LARGE_INTEGER zero = {0};
    SetFilePointerEx(f, zero, NULL, FILE_BEGIN);

    SetLastError(0);
    n = 99;
    ret = ReadFile(f, BAD, 4, &n, NULL);
    report("ReadFile into a bad buffer", ret, n);
    printf("position after: %lu\n", position(f));

    // A read-only page, and a buffer that runs from a committed page into a
    // reserved one.
    char *mem = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_READWRITE);
    VirtualAlloc(mem, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(mem, 0x1000, PAGE_READONLY, &old);
    SetLastError(0);
    n = 99;
    ret = ReadFile(f, mem, 4, &n, NULL);
    report("ReadFile into a read-only page", ret, n);
    printf("position after: %lu\n", position(f));

    VirtualProtect(mem, 0x1000, PAGE_READWRITE, &old);
    SetLastError(0);
    n = 99;
    ret = ReadFile(f, mem + 0x1000 - 2, 4, &n, NULL);
    report("ReadFile across into a reserved page", ret, n);
    printf("position after: %lu\n", position(f));

    SetLastError(0);
    n = 99;
    ret = ReadFile(f, mem, 4, &n, NULL);
    report("ReadFile into a good buffer", ret, n);
    printf("read: %.4s\n", mem);

    SetLastError(0);
    SIZE_T q = VirtualQuery(mem, BAD, sizeof(MEMORY_BASIC_INFORMATION));
    printf("VirtualQuery into a bad buffer: ret=%lu err=%lu\n", (unsigned long)q, GetLastError());

    CloseHandle(f);
    DeleteFileW(name);
    VirtualFree(mem, 0, MEM_RELEASE);
    printf("done\n");
    return 0;
}
