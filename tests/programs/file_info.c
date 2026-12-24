// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// GetFileInformationByHandle on files, a directory, a pipe and a closed handle, with
// file identity (the same file opened twice), and GetCurrentDirectoryW.

#include <stdio.h>
#include <wchar.h>
#include <windows.h>

static void show(const char *label, HANDLE file, BY_HANDLE_FILE_INFORMATION *info)
{
    memset(info, 0xAA, sizeof *info);
    SetLastError(0);
    BOOL ok = GetFileInformationByHandle(file, info);
    DWORD error = GetLastError();
    printf("%s: %d", label, ok);
    if (ok && info->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        // A directory's size and link count depend on the file system.
        printf(", attributes %lx\n", info->dwFileAttributes);
    else if (ok)
        printf(", attributes %lx, size %lu:%lu, links %lu, times set %d\n", info->dwFileAttributes, info->nFileSizeHigh, info->nFileSizeLow,
               info->nNumberOfLinks, info->ftLastWriteTime.dwHighDateTime != 0 && info->ftCreationTime.dwHighDateTime != 0);
    else
        printf(", error %lu\n", error);
}

static ULONGLONG id(const BY_HANDLE_FILE_INFORMATION *info)
{
    return (ULONGLONG)info->nFileIndexHigh << 32 | info->nFileIndexLow;
}

int main(void)
{
    HANDLE a = CreateFileW(L"a.txt", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    printf("open: %d\n", a != INVALID_HANDLE_VALUE);
    DWORD n;
    WriteFile(a, "hello", 5, &n, NULL);
    HANDLE b = CreateFileW(L"b.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE again = CreateFileW(L"A.TXT", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE dir = CreateFileW(L".", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

    BY_HANDLE_FILE_INFORMATION ia, ib, ia2, id_dir;
    show("a", a, &ia);
    show("b", b, &ib);
    show("a again", again, &ia2);
    show("directory", dir, &id_dir);
    printf("same file: a and a %d, a and b %d; same volume %d\n", id(&ia) == id(&ia2), id(&ia) == id(&ib),
           ia.dwVolumeSerialNumber == ib.dwVolumeSerialNumber);
    WIN32_FILE_ATTRIBUTE_DATA by_name;
    GetFileAttributesExW(L"a.txt", GetFileExInfoStandard, &by_name);
    printf("creation time as by name: %d\n", memcmp(&ia.ftCreationTime, &by_name.ftCreationTime, sizeof(FILETIME)) == 0);
    CloseHandle(a);
    CloseHandle(b);
    CloseHandle(again);
    CloseHandle(dir);
    show("closed", a, &ia);
    show("pipe", GetStdHandle(STD_OUTPUT_HANDLE), &ia);
    DeleteFileW(L"a.txt");
    DeleteFileW(L"b.txt");

    WCHAR cwd[MAX_PATH], full[MAX_PATH], tiny[2] = {7, 7};
    DWORD len = GetCurrentDirectoryW(MAX_PATH, cwd);
    printf("current directory: length right %d, as GetFullPathNameW %d\n", len == wcslen(cwd),
           GetFullPathNameW(L".", MAX_PATH, full, NULL) == len && memcmp(cwd, full, 2 * len) == 0);
    printf("size query: %d\n", GetCurrentDirectoryW(0, NULL) == len + 1);
    printf("too small: %d, buffer untouched after the start %d\n", GetCurrentDirectoryW(2, tiny) == len + 1, tiny[1] == 7);
    return 0;
}
