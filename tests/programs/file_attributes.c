// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// The read-only attribute (SetFileAttributesW) and what it refuses, and file times
// (SetFileTime), on files and a directory.

#include <stdio.h>
#include <windows.h>

#define SHARE (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)

static void result(const char *label, BOOL ok)
{
    DWORD error = GetLastError();
    if (ok)
        printf("%s: ok\n", label);
    else
        printf("%s: error %lu\n", label, error);
}

static void attributes(const char *label, const wchar_t *name)
{
    WIN32_FIND_DATAW found;
    HANDLE find = FindFirstFileW(name, &found);
    printf("%s: %lx, listed %lx\n", label, GetFileAttributesW(name), find == INVALID_HANDLE_VALUE ? 0 : found.dwFileAttributes);
    if (find != INVALID_HANDLE_VALUE)
        FindClose(find);
}

static void try_open(const char *label, const wchar_t *name, DWORD access, DWORD creation)
{
    HANDLE file = CreateFileW(name, access, SHARE, NULL, creation, 0, NULL);
    result(label, file != INVALID_HANDLE_VALUE);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
}

static void create(const wchar_t *name)
{
    DWORD n;
    HANDLE file = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    WriteFile(file, "hello", 5, &n, NULL);
    CloseHandle(file);
}

static FILETIME ticks(ULONGLONG t)
{
    FILETIME f = {(DWORD)t, (DWORD)(t >> 32)};
    return f;
}

static void times(const char *label, HANDLE file)
{
    BY_HANDLE_FILE_INFORMATION i;
    memset(&i, 0, sizeof i);
    BOOL ok = GetFileInformationByHandle(file, &i);
    printf("%s: %d, accessed %08lx%08lx, written %08lx%08lx\n", label, ok, i.ftLastAccessTime.dwHighDateTime,
           i.ftLastAccessTime.dwLowDateTime, i.ftLastWriteTime.dwHighDateTime, i.ftLastWriteTime.dwLowDateTime);
}

static void read_only(void)
{
    create(L"a.txt");
    create(L"b.txt");
    attributes("new", L"a.txt");
    result("set read-only", SetFileAttributesW(L"A.TXT", FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY));
    attributes("read-only", L"a.txt");
    result("set again", SetFileAttributesW(L"a.txt", FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY));

    try_open("open to read", L"a.txt", GENERIC_READ, OPEN_EXISTING);
    try_open("open to write", L"a.txt", GENERIC_WRITE, OPEN_EXISTING);
    try_open("open to append", L"a.txt", FILE_APPEND_DATA, OPEN_EXISTING);
    try_open("open always to write", L"a.txt", GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS);
    try_open("overwrite", L"a.txt", GENERIC_WRITE, CREATE_ALWAYS);
    try_open("overwrite, asking to read", L"a.txt", GENERIC_READ, CREATE_ALWAYS);
    try_open("open to write attributes", L"a.txt", FILE_WRITE_ATTRIBUTES, OPEN_EXISTING);
    try_open("open to delete", L"a.txt", DELETE, OPEN_EXISTING);
    DWORD n;
    HANDLE most = CreateFileW(L"a.txt", MAXIMUM_ALLOWED, SHARE, NULL, OPEN_EXISTING, 0, NULL);
    result("open for the most allowed", most != INVALID_HANDLE_VALUE);
    result("write through it", WriteFile(most, "x", 1, &n, NULL));
    if (most != INVALID_HANDLE_VALUE)
        CloseHandle(most);
    result("delete", DeleteFileW(L"a.txt"));
    result("replace it", MoveFileExW(L"b.txt", L"a.txt", MOVEFILE_REPLACE_EXISTING));
    result("rename it", MoveFileExW(L"a.txt", L"c.txt", 0));
    attributes("renamed", L"c.txt");

    result("clear read-only", SetFileAttributesW(L"c.txt", FILE_ATTRIBUTE_ARCHIVE));
    attributes("cleared", L"c.txt");
    try_open("open to write", L"c.txt", GENERIC_WRITE, OPEN_EXISTING);

    // A handle opened before keeps its access.
    HANDLE file = CreateFileW(L"c.txt", GENERIC_WRITE, SHARE, NULL, OPEN_EXISTING, 0, NULL);
    result("set read-only while open", SetFileAttributesW(L"c.txt", FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY));
    result("write through the open handle", WriteFile(file, "x", 1, &n, NULL));
    CloseHandle(file);
    // FILE_ATTRIBUTE_NORMAL clears it too. Windows also clears the archive attribute,
    // so only the read-only bit is shown.
    result("set normal", SetFileAttributesW(L"c.txt", FILE_ATTRIBUTE_NORMAL));
    printf("read-only after normal: %lx\n", GetFileAttributesW(L"c.txt") & FILE_ATTRIBUTE_READONLY);
    result("delete", DeleteFileW(L"c.txt"));
    result("delete", DeleteFileW(L"b.txt"));

    result("missing file", SetFileAttributesW(L"missing.txt", FILE_ATTRIBUTE_NORMAL));
    result("missing directory", SetFileAttributesW(L"missing\\a.txt", FILE_ATTRIBUTE_NORMAL));
    CreateDirectoryW(L"dir", NULL);
    result("directory", SetFileAttributesW(L"dir", FILE_ATTRIBUTE_DIRECTORY));
    attributes("directory", L"dir");
    // Read-only on a directory does not protect what is in it.
    result("read-only directory", SetFileAttributesW(L"dir", FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY));
    attributes("read-only directory", L"dir");
    try_open("create in it", L"dir\\a.txt", GENERIC_WRITE, CREATE_NEW);
    result("delete in it", DeleteFileW(L"dir\\a.txt"));
    result("remove it", RemoveDirectoryW(L"dir"));
    result("clear it", SetFileAttributesW(L"dir", FILE_ATTRIBUTE_NORMAL));
    attributes("cleared directory", L"dir");
}

// CreateFileW with the read-only attribute.
static void create_read_only(void)
{
    DWORD n;
    HANDLE file = CreateFileW(L"n.txt", GENERIC_WRITE, SHARE, NULL, CREATE_NEW, FILE_ATTRIBUTE_READONLY, NULL);
    result("create read-only", file != INVALID_HANDLE_VALUE);
    result("write to it", WriteFile(file, "hello", 5, &n, NULL));
    CloseHandle(file);
    printf("read-only: %lx\n", GetFileAttributesW(L"n.txt") & FILE_ATTRIBUTE_READONLY);
    try_open("open to write", L"n.txt", GENERIC_WRITE, OPEN_EXISTING);
    result("clear", SetFileAttributesW(L"n.txt", FILE_ATTRIBUTE_NORMAL));

    // Only a file created or overwritten takes the attribute.
    file = CreateFileW(L"n.txt", GENERIC_WRITE, SHARE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_READONLY, NULL);
    CloseHandle(file);
    printf("read-only after opening: %lx\n", GetFileAttributesW(L"n.txt") & FILE_ATTRIBUTE_READONLY);
    file = CreateFileW(L"n.txt", GENERIC_WRITE, SHARE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_READONLY, NULL);
    CloseHandle(file);
    printf("read-only after overwriting: %lx\n", GetFileAttributesW(L"n.txt") & FILE_ATTRIBUTE_READONLY);
    SetFileAttributesW(L"n.txt", FILE_ATTRIBUTE_NORMAL);
    result("delete", DeleteFileW(L"n.txt"));
}

static void file_times(void)
{
    FILETIME a = ticks(126444736000000000ULL), b = ticks(134115840123456700ULL), c = ticks(116444736000000000ULL), none = {0, 0};
    create(L"t.txt");
    HANDLE file = CreateFileW(L"t.txt", FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, SHARE, NULL, OPEN_EXISTING, 0, NULL);
    BY_HANDLE_FILE_INFORMATION before, after;
    GetFileInformationByHandle(file, &before);
    result("set both", SetFileTime(file, NULL, &a, &b));
    times("both", file);
    result("set written", SetFileTime(file, NULL, NULL, &c));
    times("written", file);
    result("set accessed", SetFileTime(file, NULL, &b, NULL));
    times("accessed", file);
    result("set none", SetFileTime(file, NULL, NULL, NULL));
    result("set zero", SetFileTime(file, NULL, &none, &none));
    times("unchanged", file);
    GetFileInformationByHandle(file, &after);
    printf("creation time unchanged: %d\n", memcmp(&before.ftCreationTime, &after.ftCreationTime, sizeof(FILETIME)) == 0);
    CloseHandle(file);
    result("closed handle", SetFileTime(file, NULL, &a, &a));

    WIN32_FIND_DATAW found;
    HANDLE find = FindFirstFileW(L"t.txt", &found);
    printf("listed: written %08lx%08lx\n", found.ftLastWriteTime.dwHighDateTime, found.ftLastWriteTime.dwLowDateTime);
    FindClose(find);

    file = CreateFileW(L"t.txt", GENERIC_READ, SHARE, NULL, OPEN_EXISTING, 0, NULL);
    result("handle open to read", SetFileTime(file, NULL, NULL, &a));
    CloseHandle(file);
    file = CreateFileW(L"t.txt", GENERIC_WRITE, SHARE, NULL, OPEN_EXISTING, 0, NULL);
    result("handle open to write", SetFileTime(file, NULL, NULL, &a));
    CloseHandle(file);

    SetFileAttributesW(L"t.txt", FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY);
    file = CreateFileW(L"t.txt", FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, SHARE, NULL, OPEN_EXISTING, 0, NULL);
    result("read-only file", SetFileTime(file, NULL, &a, &b));
    times("read-only file", file);
    CloseHandle(file);
    SetFileAttributesW(L"t.txt", FILE_ATTRIBUTE_ARCHIVE);
    DeleteFileW(L"t.txt");

    HANDLE dir = CreateFileW(L"dir", FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, SHARE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    result("directory", SetFileTime(dir, NULL, NULL, &a));
    GetFileInformationByHandle(dir, &after);
    printf("directory: written %08lx%08lx\n", after.ftLastWriteTime.dwHighDateTime, after.ftLastWriteTime.dwLowDateTime);
    CloseHandle(dir);
    RemoveDirectoryW(L"dir");
}

int main(void)
{
    read_only();
    create_read_only();
    file_times();
    return 0;
}
