// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
// bathyal-allow-stub-32: kernel32.GetModuleHandleW
//
// FindFirstFileExW as sqlite3.exe's C runtime calls it: the standard information
// level, a search by name, no filter and no flags. The listings use a directory made
// here, because the current directory holds different files on each side.
// Printing a wide name makes MinGW's i686 wcrtomb look for msvcrt.dll with
// GetModuleHandleW, and it falls back when there is none.

#include <stdio.h>
#include <string.h>
#include <windows.h>

static int recent(FILETIME time)
{
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    LONGLONG age = (LONGLONG)(((ULONGLONG)now.dwHighDateTime << 32 | now.dwLowDateTime) -
                              ((ULONGLONG)time.dwHighDateTime << 32 | time.dwLowDateTime));
    return age > -600000000LL && age < 600000000LL;
}

static void list(const char *label, const WCHAR *pattern)
{
    WIN32_FIND_DATAW data;
    memset(&data, 0xAA, sizeof data);
    SetLastError(0);
    HANDLE find = FindFirstFileExW(pattern, FindExInfoStandard, &data, FindExSearchNameMatch, NULL, 0);
    if (find == INVALID_HANDLE_VALUE) {
        printf("%s: none, error %lu\n", label, GetLastError());
        return;
    }
    printf("%s: error %lu\n", label, GetLastError());
    do {
        printf("  %ls: attributes %lx, size %lu:%lu, times recent %d %d %d\n", data.cFileName, data.dwFileAttributes, data.nFileSizeHigh,
               data.nFileSizeLow, recent(data.ftCreationTime), recent(data.ftLastAccessTime), recent(data.ftLastWriteTime));
        memset(&data, 0xAA, sizeof data);
    } while (FindNextFileW(find, &data));
    printf("  then error %lu\n", GetLastError());
    printf("  FindNextFileW again: %d", FindNextFileW(find, &data));
    printf(", error %lu\n", GetLastError());
    printf("  FindClose: %d\n", FindClose(find));
}

// A name with nothing to search for. A search that starts is only reported, because
// what it finds can differ on each side.
static void nameless(const char *label, const WCHAR *name)
{
    WIN32_FIND_DATAW data;
    for (int ex = 0; ex < 2; ex++) {
        SetLastError(0);
        HANDLE find = ex ? FindFirstFileExW(name, FindExInfoStandard, &data, FindExSearchNameMatch, NULL, 0) : FindFirstFileW(name, &data);
        DWORD error = GetLastError();
        printf("%s, %s: found %d, error %lu\n", label, ex ? "FindFirstFileExW" : "FindFirstFileW", find != INVALID_HANDLE_VALUE, error);
        if (find != INVALID_HANDLE_VALUE)
            FindClose(find);
    }
}

static void create(const WCHAR *name, const char *text)
{
    DWORD n;
    HANDLE file = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    WriteFile(file, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(file);
}

int main(void)
{
    CreateDirectoryW(L"tree", NULL);
    CreateDirectoryW(L"tree\\Sub", NULL);
    CreateDirectoryW(L"tree\\empty", NULL);
    create(L"tree\\b.txt", "bb");
    create(L"tree\\A.txt", "a");
    create(L"tree\\Sub\\c.txt", "ccc");

    list("everything", L"tree\\*");
    list("forward slashes", L"./tree/Sub/*");
    list("both slashes", L"tree/Sub\\*");
    list("another case", L"TREE\\sub\\*");
    list("two separators", L"tree\\\\Sub\\\\*");
    list("an empty directory", L"tree\\empty\\*");
    list("one name", L"tree\\a.TXT");
    list("a directory by name", L"tree\\sub");
    list("no match", L"tree\\*.none");
    list("a missing name", L"tree\\missing");
    list("a missing directory", L"missing\\*");
    list("inside a file", L"tree\\b.txt\\*");

    nameless("an empty name", L"");
    nameless("a directory and a separator", L"tree\\");
    nameless("a directory and a slash", L"tree/");
    nameless("a directory and two separators", L"tree\\\\");
    nameless("a missing directory and a separator", L"missing\\");
    nameless("a directory in a missing one and a separator", L"missing\\sub\\");
    nameless("a file and a separator", L"tree\\b.txt\\");
    nameless("the root", L"C:\\");
    nameless("the root without a drive", L"\\");

    // Two searches at once, one inside the other, as fsdir does.
    WIN32_FIND_DATAW outer, inner;
    HANDLE first = FindFirstFileExW(L"tree\\*.txt", FindExInfoStandard, &outer, FindExSearchNameMatch, NULL, 0);
    HANDLE second = FindFirstFileExW(L"tree\\Sub\\*.txt", FindExInfoStandard, &inner, FindExSearchNameMatch, NULL, 0);
    printf("two searches: %ls, %ls", outer.cFileName, inner.cFileName);
    printf(", inner next %d", FindNextFileW(second, &inner));
    printf(", outer next %d", FindNextFileW(first, &outer));
    printf(" %ls\n", outer.cFileName);
    FindClose(second);
    FindClose(first);

    DeleteFileW(L"tree\\Sub\\c.txt");
    DeleteFileW(L"tree\\A.txt");
    DeleteFileW(L"tree\\b.txt");
    RemoveDirectoryW(L"tree\\empty");
    RemoveDirectoryW(L"tree\\Sub");
    printf("cleaned up: %d\n", RemoveDirectoryW(L"tree"));
    return 0;
}
