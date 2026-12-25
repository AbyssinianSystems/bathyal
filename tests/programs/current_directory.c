// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
// bathyal-allow-stub-32: kernel32.GetModuleHandleW
//
// SetCurrentDirectoryW as SQLite's .cd calls it: what GetCurrentDirectoryW then
// returns, which files relative names find, and the errors for names that lead to no
// directory. Paths are printed from the directory the program starts in, because that
// differs on each side.
// Printing a wide name makes MinGW's i686 wcrtomb look for msvcrt.dll with
// GetModuleHandleW, and it falls back when there is none.

#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static WCHAR start[MAX_PATH];

// The part of a path below the starting directory, which may be a drive's root.
static const WCHAR *below(const WCHAR *path)
{
    size_t n = wcslen(start);
    if (wcslen(path) < n || memcmp(path, start, n * sizeof *path) != 0)
        return L"(outside)";
    path += n;
    return *path == L'\\' ? path + 1 : path;
}

static BOOL same(const WCHAR *a, const WCHAR *b)
{
    size_t n = wcslen(a);
    return n == wcslen(b) && memcmp(a, b, n * sizeof *a) == 0;
}

static void where(void)
{
    WCHAR now[MAX_PATH], full[MAX_PATH];
    DWORD length = GetCurrentDirectoryW(MAX_PATH, now);
    GetFullPathNameW(L"file.txt", MAX_PATH, full, NULL);
    printf("  now in \"%ls\", length right %d, file.txt is \"%ls\"\n", below(now), length == wcslen(now), below(full));
}

static void change(const char *label, const WCHAR *name)
{
    SetLastError(0);
    BOOL ok = SetCurrentDirectoryW(name);
    DWORD error = GetLastError();
    if (ok)
        printf("%s: 1\n", label);
    else
        printf("%s: 0, error %lu\n", label, error);
    where();
}

static void create(const WCHAR *name)
{
    HANDLE file = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    printf("create %ls: %d\n", name, file != INVALID_HANDLE_VALUE);
    CloseHandle(file);
}

static void exists(const WCHAR *name)
{
    printf("  %ls exists: %d\n", name, GetFileAttributesW(name) != INVALID_FILE_ATTRIBUTES);
}

static DWORD WINAPI other_thread(void *unused)
{
    (void)unused;
    where();
    return 0;
}

int main(void)
{
    WCHAR program[MAX_PATH], again[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, start);
    GetModuleFileNameW(NULL, program, MAX_PATH);
    CreateDirectoryW(L"Dir", NULL);
    CreateDirectoryW(L"Dir\\sub", NULL);
    create(L"top.txt");

    change("a directory", L"Dir");
    create(L"in.txt");
    exists(L"in.txt");
    exists(L"top.txt");
    exists(L"..\\top.txt");
    exists(L"C:in.txt");
    printf("the program's path is the same: %d\n", GetModuleFileNameW(NULL, again, MAX_PATH) != 0 && same(program, again));
    printf("in another thread\n");
    HANDLE thread = CreateThread(NULL, 0, other_thread, NULL, 0, NULL);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);

    change("one inside it, with a separator", L"sub\\");
    change("its parent", L"..");
    change("the same directory", L".");
    change("a missing name", L"missing");
    change("in a missing directory", L"missing\\sub");
    change("a file", L"in.txt");
    change("a file and a separator", L"in.txt\\");
    change("an empty name", L"");
    change("a name that is not valid", L"a?b");
    change("a drive that is not there", L"B:\\");
    WCHAR big[400];
    wmemset(big, L'a', 399);
    big[399] = 0;
    change("a name of 399 characters", big);

    change("the start, by full path", start);
    change("another case and slashes", L"./DIR/SUB");
    change("two up", L"..\\..");
    change("spaces and periods at the end", L"dir. .");
    change("back", L"..");

    DeleteFileW(L"Dir\\in.txt");
    DeleteFileW(L"top.txt");
    RemoveDirectoryW(L"Dir\\sub");
    printf("cleaned up: %d\n", RemoveDirectoryW(L"Dir"));

    // Only the drive's root ends in a separator.
    WCHAR path[4] = {start[0], start[1], start[2], 0};
    BOOL ok = SetCurrentDirectoryW(path);
    DWORD length = GetCurrentDirectoryW(MAX_PATH, again);
    printf("the root: %d, length %lu, as given %d\n", ok, length, same(path, again));
    return 0;
}
